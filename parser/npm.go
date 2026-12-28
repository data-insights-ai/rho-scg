package parser

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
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
	// Version 2 has both maps: npm 7 and later read one, npm 6 the other.
	c.packages(lf.Packages)
	c.dependencies(lf.Dependencies, len(lf.Packages) > 0)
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

const (
	reasonNotNPM      = "not from an npm registry (git, file or URL): there is no published version to compare with"
	reasonNoIntegrity = "the lock file states no sha512 of it, so it does not say which file is installed"
)

var npmVersionPattern = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]*$`)

// add records one version. Its integrity is compared with the published one, so
// the address it is fetched from does not matter; without one the address must
// be where the npm registry keeps this version.
func (c *npmCollector) add(name, version, resolved, integrity string, bundled bool) {
	declared := name + "@" + version
	bundled = bundled && resolved == "" && integrity == ""
	strong := len(SHA512Digests(integrity)) > 0
	official := fromNPMRegistry(name, version, resolved)
	if !npmVersionPattern.MatchString(version) || !strong && !bundled && !official {
		if resolved != "" {
			declared = name + "@" + resolved
		}
		c.unsupported(declared, name, version, cmp.Or(resolved, version), reasonNotNPM)
		return
	}
	if !strong && !bundled {
		c.unsupported(declared, name, version, cmp.Or(resolved, version), reasonNoIntegrity)
	}
	if key := declared + " " + integrity + " " + resolved; !c.seen[key] {
		c.seen[key] = true
		tool := makeNPMToolRef(name, version, integrity)
		tool.Host, tool.File = HostOf(resolved), FileOf(resolved)
		if !official {
			tool.Address = withoutCredentials(resolved)
		}
		c.tools = append(c.tools, tool)
	}
}

var integrityPattern = regexp.MustCompile(`^[a-z0-9]+-[A-Za-z0-9+/=]+(?: [a-z0-9]+-[A-Za-z0-9+/=]+)*$`)

// SHA512Digests returns the sha512 digests of an integrity. npm uses the
// strongest algorithm and accepts any of its digests. Anything npm does not write
// itself states nothing: npm might read it differently.
func SHA512Digests(integrity string) []string {
	if !integrityPattern.MatchString(integrity) {
		return nil
	}
	return slices.DeleteFunc(strings.Fields(integrity), func(digest string) bool {
		return !strings.HasPrefix(digest, "sha512-")
	})
}

func (c *npmCollector) unsupported(raw, name, version, address, reason string) {
	if !c.seen["?"+raw] {
		c.seen["?"+raw] = true
		c.wf.unsupported("npm", raw, reason)
		u := &c.wf.Unsupported[len(c.wf.Unsupported)-1]
		u.Name, u.Version, u.Host, u.File, u.Local = name, version, HostOf(address), FileOf(address), local(address)
	}
}

// packages reads the "packages" map of lockfile version 2 and 3.
func (c *npmCollector) packages(packages map[string]npmPkgEntry) {
	for key, pkg := range packages {
		name := extractNPMPackageName(key)
		doubt := pkg.doubt(key)
		if name == "" || pkg.Link { // the project itself or one of its workspaces
			if doubt != "" {
				c.unclear(UnclearEntry{Raw: strings.TrimSpace(key + " " + pkg.Resolved), Reason: doubt})
			}
			continue
		}
		c.judge(strings.TrimSpace(key+" "+pkg.Resolved), name, cmp.Or(pkg.Name, name), doubt, pkg.InBundle)
		if pkg.Name != "" {
			name = pkg.Name // installed under an alias
		}
		// A bundled package comes inside the tarball of the one that needs it.
		c.add(name, pkg.Version, pkg.Resolved, pkg.Integrity, pkg.InBundle)
	}
}

// fromNPMRegistry reports whether a tarball is the public registry's of this
// version. An empty address is one npm left out
// (omit-lockfile-registry-resolved).
func fromNPMRegistry(name, version, resolved string) bool {
	if resolved == "" {
		return true
	}
	u, err := url.Parse(resolved)
	return err == nil && u.Scheme == "https" && (u.Host == "registry.npmjs.org" || u.Host == "registry.yarnpkg.com") &&
		u.Path == "/"+name+"/-/"+name[strings.LastIndex(name, "/")+1:]+"-"+version+".tgz"
}

// HostOf is the host of an address, with its port, in small letters; empty if none can
// be told.
func HostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	if port := map[string]string{"https": ":443", "http": ":80"}[u.Scheme]; port != "" {
		host = strings.TrimSuffix(host, port)
	}
	return host
}

// FileOf is an http address in a form in which two can be compared, without
// credentials and fragment. It is empty for one that programs may read differently.
func FileOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(address, "\\ ") {
		return ""
	}
	written := strings.ToLower(u.EscapedPath())
	for _, code := range []string{"%2f", "%5c", "%25"} {
		if strings.Contains(written, code) {
			return ""
		}
	}
	for i, segment := range strings.Split(u.Path, "/") {
		if i > 0 && segment == "" || segment == "." || segment == ".." {
			return ""
		}
	}
	if u.Path == "" {
		return ""
	}
	return u.Scheme + "://" + HostOf(address) + u.Path
}

// local reports whether a source is a file of the project; Windows reads two slashes
// as a host.
func local(source string) bool {
	return strings.HasPrefix(source, "file:") && !strings.Contains(source, "//") && !strings.Contains(source, `\`)
}

// PublicNPM reports whether a host, with or without a port, is one of the public npm
// registry.
func PublicNPM(host string) bool {
	name, _, _ := strings.Cut(strings.ToLower(host), ":")
	name = strings.TrimSuffix(name, ".")
	return name == "registry.npmjs.org" || name == "registry.npmjs.com" || name == "registry.yarnpkg.com"
}

// dependencies reads the nested "dependencies" map of lockfile version 1.
func (c *npmCollector) dependencies(deps map[string]npmDepEntry, workspaces bool) {
	for name, dep := range deps {
		installed, version := name, dep.Version
		if alias, ok := strings.CutPrefix(version, "npm:"); ok {
			if at := strings.LastIndex(alias, "@"); at > 0 {
				name, version = alias[:at], alias[at+1:]
			}
		}
		c.judge(strings.TrimSpace(installed+" "+dep.Version+" "+dep.Resolved), installed, name, dep.doubt(version), dep.Bundled)
		// The workspaces are links in "packages", and directories here.
		if dir, ok := strings.CutPrefix(version, "file:"); !ok || !workspaces || strings.HasSuffix(dir, "gz") || strings.HasSuffix(dir, ".tar") {
			c.add(name, version, dep.Resolved, dep.Integrity, dep.Bundled)
		}
		c.dependencies(dep.Dependencies, workspaces)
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

func makeNPMToolRef(name, version, integrity string) ToolRef {
	ref := ToolRef{
		Ecosystem: "npm",
		Reference: name + "@" + version,
		Name:      name,
		Version:   version,
		Integrity: integrity,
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
	Name      string `json:"name"`
	Version   string `json:"version"`
	Resolved  string `json:"resolved"`
	Integrity string `json:"integrity"`
	Link      bool   `json:"link"`
	InBundle  bool   `json:"inBundle"`

	Other map[string]jsontext.Value `json:",embed"`
}

// npmDepEntry is a v1 dependency entry (may contain nested dependencies).
type npmDepEntry struct {
	Version      string                 `json:"version"`
	Resolved     string                 `json:"resolved"`
	Integrity    string                 `json:"integrity"`
	Bundled      bool                   `json:"bundled"`
	From         string                 `json:"from"`
	Dependencies map[string]npmDepEntry `json:"dependencies"`

	Other map[string]jsontext.Value `json:",embed"`
}
