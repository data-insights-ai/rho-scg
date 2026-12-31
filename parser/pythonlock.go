package parser

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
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
		tools[i].StepName, tools[i].JobName = pythonStep, pythonJob
	}
	wf.Tools = tools
	wf.Steps = []StepDef{{Name: pythonStep, Job: pythonJob, Order: 0}}
	return wf, nil
}

const (
	pythonStep = "dependencies"
	pythonJob  = "pip-install"

	reasonNotPyPI     = "not from PyPI (another index, a path, an address or version control), so it cannot be compared with PyPI"
	reasonNoPyVersion = "the lock file states no version, so there is no artifact to record"
)

// parsePythonTOMLLock reads what poetry.lock and uv.lock share: an array of
// package tables, each with a name and a version. The keys are read as they are:
// a struct would also take "Package" for "package", which the tools ignore.
func parsePythonTOMLLock(path string, content []byte, wf *WorkflowFile) ([]ToolRef, error) {
	var lock map[string]any
	if err := decodeTOML(content, &lock); err != nil {
		return nil, fmt.Errorf("parse python lockfile %s: %w", path, err)
	}
	packages, ok := tomlTables(lock["package"])
	if !ok {
		return nil, fmt.Errorf("parse python lockfile %s: package is not a list of tables", path)
	}
	poetry := filepath.Base(path) == "poetry.lock"
	tools := pythonTools{at: make(map[string]int, len(packages))}
	for _, pkg := range packages {
		written, _ := pkg["name"].(string)
		version, _ := pkg["version"].(string)
		source, isTable := pkg["source"].(map[string]any)
		name := normalizePyPIName(written)
		tool := ToolRef{
			Ecosystem: "pypi", Reference: name + "@" + version, Name: name, Version: version,
			StepName: pythonStep, JobName: pythonJob, Index: indexOf(poetry, source), SHA256: pythonDigests(poetry, lock, written, pkg),
		}
		switch {
		case name == "":
			return nil, fmt.Errorf("parse python lockfile %s: a package without a name", path)
		case !poetry && ownProject(source):
			// uv lists the project being locked, and a workspace lists its
			// members. They are not dependencies and reporting them as
			// gaps would be noise about your own code.
			continue
		case pkg["source"] != nil && !isTable || !fromPyPI(source):
			wf.unsupported("pypi", strings.TrimSpace(name+" "+version+" "+sourceAddress(source)), reasonNotPyPI)
			if tool.Index != "" && version != "" {
				wf.Unsupported[len(wf.Unsupported)-1].Tool = &tool
			}
			continue
		case version == "":
			wf.unsupported("pypi", name, reasonNoPyVersion)
			continue
		}
		if address, ok := otherPyPIFile(name, version, pkg); ok {
			wf.unsupported("pypi", name+" "+version+" "+address, "the lock file takes it from a file that is not PyPI's of this name and version")
			wf.Unsupported[len(wf.Unsupported)-1].Tool = &tool
			continue
		}
		tools.add(tool)
	}
	return tools.list, nil
}

// pythonTools are the packages of a lock file. What stands there twice is one, which
// accepts the files of both.
type pythonTools struct {
	list []ToolRef
	at   map[string]int
}

func (p *pythonTools) add(t ToolRef) {
	id := t.Reference + " " + t.Index
	if i, ok := p.at[id]; ok {
		p.list[i].SHA256 = append(p.list[i].SHA256, t.SHA256...)
		return
	}
	p.at[id] = len(p.list)
	p.list = append(p.list, t)
}

// indexOf is the index uv.lock or poetry.lock takes a package from, as that tool reads
// it: the other one's keys mean nothing to it. It is empty for any other source.
func indexOf(poetry bool, source map[string]any) string {
	address, _ := source["registry"].(string)
	kind, typed := source["type"]
	switch {
	case len(source) == 0, poetry && !typed:
		return "https://pypi.org/simple"
	case poetry && kind == "legacy":
		address, _ = source["url"].(string)
	case poetry, len(source) != 1:
		return ""
	}
	return withoutCredentials(address)
}

// pythonDigests are the sha256 of all files the tool accepts of a package. Each list it
// may read counts, and one without files as a file without a digest: it checks none then.
func pythonDigests(poetry bool, lock map[string]any, name string, pkg map[string]any) []string {
	lists := []any{pkg["wheels"]}
	if sdist := pkg["sdist"]; sdist != nil {
		lists = append(lists, []any{sdist})
	}
	if poetry {
		lists = nil
		if files, ok := pkg["files"]; ok {
			lists = append(lists, files)
		}
		metadata, _ := lock["metadata"].(map[string]any) // where older versions list them
		older, _ := metadata["files"].(map[string]any)
		if files, ok := older[name]; ok {
			lists = append(lists, files)
		}
	}
	var out []string
	for _, list := range lists {
		tables, ok := tomlTables(list)
		if !ok || poetry && len(tables) == 0 {
			tables = []map[string]any{{}}
		}
		for _, file := range tables {
			out = append(out, sha256Of(file["hash"]))
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// sha256Of is the digest in "sha256:…", empty if the value is anything else.
func sha256Of(stated any) string {
	text, _ := stated.(string)
	digest, ok := strings.CutPrefix(text, "sha256:")
	if digest = strings.ToLower(digest); !ok || !sha256Pattern.MatchString(digest) {
		return ""
	}
	return digest
}

// ownProject reports whether a uv source is the locked project itself or
// a workspace member rather than a dependency.
func ownProject(source map[string]any) bool {
	for _, key := range []string{"editable", "virtual", "workspace"} {
		if _, ok := source[key]; ok {
			return len(source) == 1 // beside another key, uv may use that one
		}
	}
	return false
}

// tomlTables returns an array of tables, in either way TOML writes one.
func tomlTables(value any) ([]map[string]any, bool) {
	switch list := value.(type) {
	case nil:
		return nil, true
	case []map[string]any:
		return list, true
	case []any:
		var tables []map[string]any
		for _, entry := range list {
			table, ok := entry.(map[string]any)
			if !ok {
				return nil, false
			}
			tables = append(tables, table)
		}
		return tables, true
	}
	return nil, false
}

// otherPyPIFile returns the address of a file uv would install although it is
// not PyPI's of this package. uv itself compares only the version.
func otherPyPIFile(name, version string, pkg map[string]any) (string, bool) {
	files, ok := tomlTables(pkg["wheels"])
	if sdist, isTable := pkg["sdist"].(map[string]any); isTable {
		files = append(files, sdist)
	} else if pkg["sdist"] != nil {
		ok = false
	}
	if !ok {
		return "files that could not be read", true
	}
	for _, file := range files {
		for key, value := range file {
			address, isText := value.(string)
			if key == "path" || key == "url" && (!isText || !pypiFile(address, name, version)) {
				return fmt.Sprint(value), true
			}
		}
	}
	return "", false
}

// fromPyPI reports whether a package comes from PyPI. poetry records no source
// table for those, so an absent source means yes.
func fromPyPI(source map[string]any) bool {
	if len(source) == 0 {
		return true
	}
	registry, _ := source["registry"].(string)
	return len(source) == 1 && IsPyPI(registry)
}

// IsPyPI reports whether an index address is PyPI's own.
func IsPyPI(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Host == "pypi.org" && strings.TrimSuffix(u.Path, "/") == "/simple"
}

// pypiFile reports whether an address is PyPI's of a file of this version.
func pypiFile(address, name, version string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host != "files.pythonhosted.org" {
		return false
	}
	return PythonFile(u.Path[strings.LastIndex(u.Path, "/")+1:], name, version)
}

// PythonFile reports whether a file is one of this version by its name.
func PythonFile(file, name, version string) bool {
	if wheel, ok := strings.CutSuffix(file, ".whl"); ok {
		parts := strings.Split(wheel, "-")
		return len(parts) >= 5 && normalizePyPIName(parts[0]) == name && sameVersion(parts[1], version)
	}
	for _, extension := range []string{".tar.gz", ".zip", ".tar.bz2", ".tgz", ".tar.xz"} {
		if sdist, ok := strings.CutSuffix(file, extension); ok {
			dash := strings.LastIndex(sdist, "-")
			return dash > 0 && normalizePyPIName(sdist[:dash]) == name && sameVersion(sdist[dash+1:], version)
		}
	}
	return false
}

// versionPattern is PEP 440's, appendix B: epoch, release, pre, post, dev and
// local version.
var versionPattern = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

var preReleases = map[string]string{"alpha": "a", "a": "a", "beta": "b", "b": "b", "preview": "rc", "pre": "rc", "c": "rc", "rc": "rc"}

// canonicalVersion is the one spelling PEP 440 gives a version: "1.0.0-beta1"
// and "1.0b1" are the same, "1.11.0" and "11.1.0" are not.
func canonicalVersion(version string) (string, bool) {
	m := versionPattern.FindStringSubmatch(strings.ToLower(strings.TrimSpace(version)))
	if m == nil {
		return "", false
	}
	number := func(s string) string { return cmp.Or(strings.TrimLeft(s, "0"), "0") }
	release := strings.Split(m[2], ".")
	for i := range release {
		release[i] = number(release[i])
	}
	for len(release) > 1 && release[len(release)-1] == "0" {
		release = release[:len(release)-1]
	}
	out := number(m[1]) + "!" + strings.Join(release, ".")
	if m[3] != "" {
		out += preReleases[m[3]] + number(m[4])
	}
	if m[5] != "" || m[6] != "" {
		out += ".post" + number(m[5]+m[7])
	}
	if m[8] != "" {
		out += ".dev" + number(m[9])
	}
	if m[10] != "" {
		out += "+" + strings.NewReplacer("-", ".", "_", ".").Replace(m[10])
	}
	return out, true
}

// sameVersion compares the version of a file name with that of the lock file.
func sameVersion(a, b string) bool {
	first, ok := canonicalVersion(a)
	second, known := canonicalVersion(b)
	return ok && known && first == second
}

// sourceAddress names where a package comes from, for the reader and so that
// another address is another entry.
func sourceAddress(source map[string]any) string {
	var parts []string
	for _, key := range slices.Sorted(maps.Keys(source)) {
		parts = append(parts, fmt.Sprint(source[key]))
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
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"sources"`
	}
	if raw, ok := lock["_meta"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, fmt.Errorf("parse python lockfile %s: _meta: %w", path, err)
		}
	}
	index := map[string]string{}
	for i, source := range meta.Sources {
		if _, twice := index[source.Name]; twice {
			index[source.Name] = "one of two sources of this name"
		} else {
			index[source.Name] = withoutCredentials(source.URL)
		}
		if i == 0 {
			index[""] = index[source.Name] // where pipenv looks if an entry names none
		}
		if !IsPyPI(source.URL) {
			wf.unsupported("pypi", "source "+source.URL, "packages may come from another index than PyPI, which they are compared with")
		}
	}
	tools := pythonTools{at: map[string]int{}}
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
			from, isText := entry["index"].(string)
			at, known := index[from]
			if entry["index"] != nil && (!known || !isText) {
				at = "a source the lock file does not name"
			}
			hashes := pipHashes(entry["hashes"])
			if len(hashes) == 0 {
				hashes = []string{""} // pipenv writes them
			}
			tools.add(ToolRef{Ecosystem: "pypi", Reference: ref, Name: name, Version: version, Index: at, SHA256: hashes})
		}
	}
	return tools.list, nil
}

// pipHashes are the sha256 among the digests of an entry: any of them is accepted.
func pipHashes(value any) []string {
	list, _ := value.([]any)
	var out []string
	for _, v := range list {
		out = append(out, sha256Of(v))
	}
	return out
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
