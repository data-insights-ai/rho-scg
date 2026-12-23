package parser

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// PythonLockParser reads the three lock files a Python project actually
// resolves to: poetry.lock, uv.lock and Pipfile.lock.
//
// This exists because requirements.txt is not a lock file. A hand-written
// one names what the author asked for, not what pip installed: four lines
// there can become two hundred packages in the environment, and every one
// of those is a package somebody can compromise. Checking only the four
// named lines is checking the wrong thing. npm has never had this problem,
// because package-lock.json is the whole resolved tree and that is what
// the npm parser reads; these three files are Python's equivalent, so
// reading them gives Python projects the same coverage.
//
// All three record exact versions, so every entry is a baseline that can
// be verified. Development and optional groups are included: a compromised
// test dependency runs in the build like any other.
type PythonLockParser struct{}

// NewPythonLockParser creates a parser for Python lock files.
func NewPythonLockParser() *PythonLockParser { return &PythonLockParser{} }

// Supports reports whether this parser handles the given file path.
func (p *PythonLockParser) Supports(path string) bool {
	switch filepath.Base(path) {
	case "poetry.lock", "uv.lock", "Pipfile.lock":
		return true
	}
	return false
}

// Parse extracts every resolved package from a Python lock file.
func (p *PythonLockParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	wf := &WorkflowFile{Path: path, Type: "pypi"}

	var (
		tools []ToolRef
		err   error
	)
	switch filepath.Base(path) {
	case "poetry.lock", "uv.lock":
		tools, err = parsePythonTOMLLock(path, content, wf)
	case "Pipfile.lock":
		tools, err = parsePipfileLock(path, content, wf)
	default:
		return nil, fmt.Errorf("parse python lockfile %s: unsupported name", path)
	}
	if err != nil {
		return nil, err
	}
	wf.sortUnsupported()
	if len(tools) == 0 {
		return wf, nil
	}

	sort.Slice(tools, func(i, j int) bool { return tools[i].Reference < tools[j].Reference })
	for i := range tools {
		tools[i].StepName = "dependencies"
		tools[i].JobName = "pip-install"
	}
	wf.Tools = tools
	wf.Steps = []StepDef{{Name: "dependencies", Job: "pip-install", Order: 0}}
	return wf, nil
}

// pythonTOMLLock is the shape poetry.lock and uv.lock share: an array of
// package tables, each with a name and a version. uv.lock also lists the
// project being locked, which has no registry source and is skipped.
type pythonTOMLLock struct {
	Package []struct {
		Name    string `toml:"name"`
		Version string `toml:"version"`
		// Source is uv's; a registry source is a package from an index, an
		// editable or virtual one is the project itself or a path checkout.
		Source map[string]any `toml:"source"`
		// Sdist and Wheels are uv's files, with their addresses.
		Sdist  pythonFile   `toml:"sdist"`
		Wheels []pythonFile `toml:"wheels"`
	} `toml:"package"`
}

type pythonFile struct {
	URL string `toml:"url"`
}

const (
	reasonNotPyPI     = "not from PyPI (another index, a path, an address or version control), so it cannot be compared with PyPI"
	reasonNoPyVersion = "the lock file states no version, so there is no artifact to record"
)

func parsePythonTOMLLock(path string, content []byte, wf *WorkflowFile) ([]ToolRef, error) {
	var lock pythonTOMLLock
	if err := toml.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("parse python lockfile %s: %w", path, err)
	}
	seen := make(map[string]bool, len(lock.Package))
	tools := make([]ToolRef, 0, len(lock.Package))
	for _, pkg := range lock.Package {
		name := normalizePyPIName(pkg.Name)
		version := strings.TrimSpace(pkg.Version)
		switch {
		case name == "":
			continue
		case ownProject(pkg.Source):
			// uv lists the project being locked, and a workspace lists its
			// members. They are not dependencies and reporting them as
			// gaps would be noise about your own code.
			continue
		case !fromPyPI(pkg.Source) || !pypiFile(pkg.Sdist) || !all(pkg.Wheels, pypiFile):
			wf.unsupported("pypi", strings.TrimSpace(name+" "+version+" "+sourceAddress(pkg.Source)), reasonNotPyPI)
			continue
		case version == "":
			wf.unsupported("pypi", name, reasonNoPyVersion)
			continue
		}
		ref := name + "@" + version
		if seen[ref] {
			continue
		}
		seen[ref] = true
		tools = append(tools, ToolRef{Ecosystem: "pypi", Reference: ref, Name: name, Version: version})
	}
	return tools, nil
}

// ownProject reports whether a uv source is the locked project itself or
// a workspace member rather than a dependency.
func ownProject(source map[string]any) bool {
	for _, key := range []string{"editable", "virtual", "workspace"} {
		if _, ok := source[key]; ok {
			return true
		}
	}
	return false
}

// fromPyPI reports whether a package comes from PyPI. poetry records no source
// table for those, so an absent source means yes.
func fromPyPI(source map[string]any) bool {
	if len(source) == 0 {
		return true
	}
	registry, _ := source["registry"].(string)
	return len(source) == 1 && isPyPI(registry)
}

// isPyPI reports whether an index address is PyPI's own.
func isPyPI(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Host == "pypi.org" && strings.TrimSuffix(u.Path, "/") == "/simple"
}

func pypiFile(f pythonFile) bool {
	u, err := url.Parse(f.URL)
	return f.URL == "" || err == nil && u.Scheme == "https" && u.Host == "files.pythonhosted.org"
}

func all[T any](list []T, ok func(T) bool) bool {
	return !slices.ContainsFunc(list, func(e T) bool { return !ok(e) })
}

// sourceAddress names where a package comes from, for the reader and so that
// another address is another entry.
func sourceAddress(source map[string]any) string {
	var parts []string
	for _, key := range slices.Sorted(maps.Keys(source)) {
		if v, ok := source[key].(string); ok {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func parsePipfileLock(path string, content []byte, wf *WorkflowFile) ([]ToolRef, error) {
	// Besides _meta, every key is a group of packages: default, develop and the
	// project's own categories.
	var lock map[string]jsontext.Value
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("parse python lockfile %s: %w", path, err)
	}
	var meta struct {
		Sources []struct {
			URL string `json:"url"`
		} `json:"sources"`
	}
	if raw, ok := lock["_meta"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, fmt.Errorf("parse python lockfile %s: _meta: %w", path, err)
		}
	}
	for _, source := range meta.Sources {
		if !isPyPI(source.URL) {
			wf.unsupported("pypi", "source "+source.URL, "packages may come from another index than PyPI, which they are compared with")
		}
	}
	seen := make(map[string]bool)
	var tools []ToolRef
	for _, group := range slices.Sorted(maps.Keys(lock)) {
		if group == "_meta" {
			continue
		}
		var entries map[string]map[string]any
		if err := json.Unmarshal(lock[group], &entries); err != nil {
			return nil, fmt.Errorf("parse python lockfile %s: %s: %w", path, group, err)
		}
		for rawName, entry := range entries {
			name := normalizePyPIName(rawName)
			if name == "" {
				continue
			}
			written, _ := entry["version"].(string)
			if origin := pipfileOrigin(entry); origin != "" {
				wf.unsupported("pypi", rawName+" "+origin, reasonNotPyPI)
				continue
			}
			version := strings.TrimPrefix(strings.TrimSpace(written), "==")
			version = strings.TrimSpace(version)
			if version == "" || strings.ContainsAny(version, "<>~!*") {
				wf.unsupported("pypi", rawName+" "+written, "no exact version: the lock file records a range, so there is no artifact to record")
				continue
			}
			ref := name + "@" + version
			if seen[ref] {
				continue
			}
			seen[ref] = true
			tools = append(tools, ToolRef{Ecosystem: "pypi", Reference: ref, Name: name, Version: version})
		}
	}
	return tools, nil
}

// pipfileOrigin returns where an entry comes from if that is not an index.
func pipfileOrigin(entry map[string]any) string {
	for _, key := range []string{"git", "hg", "svn", "bzr", "path", "file", "url"} {
		if v, ok := entry[key]; ok {
			ref, _ := entry["ref"].(string)
			return strings.TrimSuffix(fmt.Sprintf("%v#%s", v, ref), "#")
		}
	}
	return ""
}

// normalizePyPIName applies PEP 503: names differing only in case or in
// runs of . _ - are the same project, so "Jinja2" and "zope.interface"
// compare equal however a lock file spells them. Without this the same
// package recorded by two tools would look like two dependencies, and a
// drift check would compare a baseline against a name that never matches.
func normalizePyPIName(raw string) string {
	name := strings.TrimSpace(raw)
	if name == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(name))
	lastDash := false
	for _, r := range strings.ToLower(name) {
		if r == '.' || r == '_' || r == '-' {
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		lastDash = false
		b.WriteRune(r)
	}
	return strings.Trim(b.String(), "-")
}
