package parser

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// NPMPackageParser parses package-lock.json files to extract npm dependencies.
type NPMPackageParser struct{}

// NewNPMPackageParser creates a new npm lockfile parser.
func NewNPMPackageParser() *NPMPackageParser {
	return &NPMPackageParser{}
}

// Supports reports whether this parser handles the given file path.
func (p *NPMPackageParser) Supports(path string) bool {
	base := filepath.Base(path)
	return base == "package-lock.json" || base == "npm-shrinkwrap.json"
}

// Parse extracts npm package references from a package-lock.json file.
func (p *NPMPackageParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	var lf npmLockfile
	if err := json.Unmarshal(content, &lf); err != nil {
		return nil, fmt.Errorf("parse npm lockfile %s: %w", path, err)
	}

	wf := &WorkflowFile{
		Path: path,
		Type: "npm",
	}

	c := &npmCollector{wf: wf, seen: map[string]bool{}}
	if len(lf.Packages) > 0 {
		c.packages(lf.Packages)
	} else {
		c.dependencies(lf.Dependencies)
	}
	wf.sortUnsupported()
	tools := c.tools

	if len(tools) == 0 {
		return wf, nil
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Reference < tools[j].Reference
	})

	for i := range tools {
		tools[i].StepName = "dependencies"
		tools[i].JobName = "npm-install"
	}

	wf.Tools = tools
	wf.Steps = []StepDef{{
		Name:  "dependencies",
		Job:   "npm-install",
		Order: 0,
	}}

	return wf, nil
}

type npmCollector struct {
	wf    *WorkflowFile
	seen  map[string]bool
	tools []ToolRef
}

const reasonNotNPM = "not from an npm registry (git, file or URL): there is no published version to compare with"

func (c *npmCollector) add(name, version string) {
	if ref := name + "@" + version; !c.seen[ref] {
		c.seen[ref] = true
		c.tools = append(c.tools, makeNPMToolRef(name, version))
	}
}

func (c *npmCollector) unsupported(raw string) {
	c.wf.Unsupported = append(c.wf.Unsupported, UnsupportedRef{Ecosystem: "npm", Raw: withoutUserInfo(raw), Reason: reasonNotNPM})
}

// packages reads the "packages" map of lockfile version 2 and 3.
func (c *npmCollector) packages(packages map[string]npmPkgEntry) {
	for key, pkg := range packages {
		name := extractNPMPackageName(key)
		if name == "" || pkg.Link {
			continue // the project itself or one of its workspaces
		}
		if pkg.Name != "" {
			name = pkg.Name // installed under an alias
		}
		switch {
		case !fromNPMRegistry(name, pkg.Resolved):
			c.unsupported(name + "@" + pkg.Resolved)
		case pkg.Version == "":
			c.unsupported(name)
		default:
			c.add(name, pkg.Version)
		}
	}
}

// fromNPMRegistry reports whether a tarball lies where npm registries, and the
// mirrors of the public one, keep the named package. An empty address is one
// npm left out (omit-lockfile-registry-resolved).
func fromNPMRegistry(name, resolved string) bool {
	if resolved == "" {
		return true
	}
	u, err := url.Parse(resolved)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") &&
		strings.Contains(u.Path, "/"+name+"/-/")
}

// dependencies reads the nested "dependencies" map of lockfile version 1.
func (c *npmCollector) dependencies(deps map[string]npmDepEntry) {
	for name, dep := range deps {
		version := dep.Version
		if alias, ok := strings.CutPrefix(version, "npm:"); ok {
			if at := strings.LastIndex(alias, "@"); at > 0 {
				name, version = alias[:at], alias[at+1:]
			}
		}
		if version == "" || strings.ContainsAny(version, ":/") {
			c.unsupported(name + "@" + version)
		} else {
			c.add(name, version)
		}
		c.dependencies(dep.Dependencies)
	}
}

// extractNPMPackageName extracts the package name from a v2/v3 key.
// Keys look like "node_modules/express" or "node_modules/@scope/pkg".
func extractNPMPackageName(key string) string {
	const prefix = "node_modules/"
	idx := strings.LastIndex(key, prefix)
	if idx < 0 {
		return ""
	}
	return key[idx+len(prefix):]
}

func makeNPMToolRef(name, version string) ToolRef {
	ref := ToolRef{
		Ecosystem: "npm",
		Reference: name + "@" + version,
		Name:      name,
		Version:   version,
	}
	// Extract owner for scoped packages (@scope/name).
	if strings.HasPrefix(name, "@") {
		if slashIdx := strings.Index(name, "/"); slashIdx >= 0 {
			ref.Owner = name[:slashIdx]
		}
	}
	return ref
}

// npmLockfile represents the structure of package-lock.json.
type npmLockfile struct {
	LockfileVersion int                    `json:"lockfileVersion"`
	Packages        map[string]npmPkgEntry `json:"packages"`
	Dependencies    map[string]npmDepEntry `json:"dependencies"`
}

// npmPkgEntry is a v2/v3 package entry.
type npmPkgEntry struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Resolved string `json:"resolved"`
	Link     bool   `json:"link"`
}

// npmDepEntry is a v1 dependency entry (may contain nested dependencies).
type npmDepEntry struct {
	Version      string                 `json:"version"`
	Dependencies map[string]npmDepEntry `json:"dependencies"`
}
