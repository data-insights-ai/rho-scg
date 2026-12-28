package parser

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Whoever opens a pull request writes the lock file. These are the forms of an entry
// in which scg and the package manager read the same name and source for certain; any
// other goes into WorkflowFile.Unclear.

var (
	npmPlainName    = regexp.MustCompile(`^` + npmNameForm + `$`)
	npmPlainVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
	// npmInstalled is where npm installs a package, below the project or a workspace.
	npmInstalled = regexp.MustCompile(`^(?:[^/\\]+/)*?node_modules/` + npmNameForm + `(/node_modules/` + npmNameForm + `)*$`)
	// dots are segments that lead elsewhere, except for .. at the beginning.
	dots       = regexp.MustCompile(`(^|/)\.(/|$)|(^|/)[^./][^/]*/(.*/)?\.\.(/|$)`)
	pnpmKey    = regexp.MustCompile(`^/?(` + npmNameForm + `)@([^()\s]+)(\([^\s]*\))?$`)
	pnpmTarget = regexp.MustCompile(`^/?(` + npmNameForm + `)@`)
)

const (
	npmNameForm = `(?:@[A-Za-z0-9~_-][A-Za-z0-9~._-]*/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*`

	reasonKey     = "the key is not in a form scg knows"
	reasonName    = "it states no name, or two"
	reasonVersion = "it states no exact version"
	reasonSource  = "it states no source, or more than one, in a form scg knows"
	reasonGit     = "it states a digest, which npm does not compare for this address"
	reasonAlias   = "it is installed under the name of another package"
	reasonBundled = "it comes inside another package, so nobody knows which file it is"
)

// What an entry may state besides name, version and source.
var (
	npmFacts = words(`dev optional devOptional peer extraneous ideallyInert license engines os cpu libc bin funding deprecated workspaces
		dependencies devDependencies optionalDependencies peerDependencies peerDependenciesMeta acceptDependencies
		bundleDependencies bundledDependencies hasInstallScript hasShrinkwrap`)
	npmOldFacts = words(`dev optional devOptional peer extraneous requires`)
	pnpmFacts   = words(`resolution name version engines os cpu libc hasBin deprecated dependencies optionalDependencies peerDependencies
		peerDependenciesMeta transitivePeerDependencies bundledDependencies dev optional requiresBuild prepare patched`)
)

func words(s string) map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(s) {
		out[w] = true
	}
	return out
}

// unknownKey is why keys beside the known ones make an entry unclear.
func unknownKey[V any](keys map[string]V, known map[string]bool) string {
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if !known[key] {
			return fmt.Sprintf("it states %.40q, which scg does not know", key)
		}
	}
	return ""
}

func (c *npmCollector) unclear(e UnclearEntry) {
	e.Raw = withoutCredentials(e.Raw)
	if id := fmt.Sprintf("!%q", e); !c.seen[id] {
		c.seen[id] = true
		c.wf.Unclear = append(c.wf.Unclear, e)
	}
}

// judge notes an entry of an npm lock file that is unclear. installed is the name the
// entry is installed under, name the one it states.
func (c *npmCollector) judge(raw, installed, name, reason string, bundled bool) {
	switch {
	case reason != "":
		c.unclear(UnclearEntry{Raw: raw, Reason: reason})
	case !npmPlainName.MatchString(installed) || !npmPlainName.MatchString(name):
		c.unclear(UnclearEntry{Raw: raw, Reason: reasonName})
	case installed != name:
		c.unclear(UnclearEntry{Raw: raw, Reason: reasonAlias, Name: name, Installed: installed})
	case bundled:
		c.unclear(UnclearEntry{Raw: raw, Reason: reasonBundled, Name: name, Installed: installed})
	}
}

// doubt is why an entry of "packages" is unclear.
func (p npmPkgEntry) doubt(key string) string {
	sourceless := p.Resolved == "" && p.Integrity == ""
	switch installed := npmInstalled.MatchString(key) && !dots.MatchString(key); {
	case !strings.Contains(strings.ToLower(key), "node_modules"): // the project or a workspace
		if !sourceless || p.Link || p.InBundle || strings.Contains(key, `\`) {
			return reasonKey
		}
		return ""
	case !installed:
		return reasonKey
	case unknownKey(p.Other, npmFacts) != "":
		return unknownKey(p.Other, npmFacts)
	case p.Link:
		if p.Resolved == "" || p.Integrity != "" || p.Version != "" || p.InBundle || strings.ContainsAny(p.Resolved, `:\`) || strings.Contains(p.Resolved, "//") {
			return reasonSource
		}
		return ""
	case !npmPlainVersion.MatchString(p.Version):
		return reasonVersion
	case p.InBundle && !sourceless:
		return reasonSource
	}
	return npmSourceDoubt(p.Resolved, p.Integrity)
}

// doubt is why an entry of "dependencies" is unclear; version is without an alias.
func (d npmDepEntry) doubt(version string) string {
	if reason := unknownKey(d.Other, npmOldFacts); reason != "" {
		return reason
	}
	if npmPlainVersion.MatchString(version) {
		if d.From != "" || d.Bundled && (d.Resolved != "" || d.Integrity != "") {
			return reasonSource
		}
		return npmSourceDoubt(d.Resolved, d.Integrity)
	}
	if version != d.Version || d.Bundled || !strings.Contains(version, ":") || d.Resolved != "" && d.Resolved != version {
		return reasonSource // an alias of an address, or two addresses
	}
	return npmSourceDoubt(version, d.Integrity)
}

var tarball = regexp.MustCompile(`(?i)\.(tgz|tar|tar\.gz)$`)

// npmSourceDoubt is why the address and digest of an entry are unclear. npm compares
// the digest of a file only: not of a repository or a directory.
func npmSourceDoubt(address, integrity string) string {
	if integrity != "" && !integrityPattern.MatchString(integrity) {
		return reasonSource
	}
	if address == "" {
		return ""
	}
	if local(address) {
		if integrity != "" && !tarball.MatchString(address) {
			return reasonGit
		}
		return ""
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || strings.ContainsAny(address, "\\ ") {
		return reasonSource
	}
	switch u.Scheme {
	case "http", "https":
		if integrity == "" || !npmReadsAsGit(u) {
			return ""
		}
	case "git", "git+ssh", "git+https", "git+http", "ssh":
		if integrity == "" {
			return ""
		}
	default:
		return reasonSource
	}
	return reasonGit
}

// npmReadsAsGit reports whether npm may clone a repository from an http address: it
// does so for those that look like one on the hosts it knows.
func npmReadsAsGit(u *url.URL) bool {
	switch strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(u.Hostname()), "www."), ".") {
	case "github.com", "gist.github.com", "bitbucket.org", "git.sr.ht":
		return true
	case "gitlab.com":
		return !strings.Contains(u.EscapedPath(), "/-/")
	}
	return false
}

// pnpmEntry is an entry of "packages" in pnpm-lock.yaml.
type pnpmEntry struct {
	keys          map[string]*yaml.Node
	name, version string // as fields
	resolution    map[string]any
}

func (e pnpmEntry) text(key string) string {
	s, _ := e.resolution[key].(string)
	return s
}

// read says what is stated about an entry, and why it is unclear.
func (e pnpmEntry) read(key string) (name, version, address, doubt string) {
	if doubt = unknownKey(e.keys, pnpmFacts); doubt != "" {
		return "", "", "", doubt
	}
	name, version = e.name, e.version
	stated := "" // the address in the key
	if m := pnpmKey.FindStringSubmatch(key); m != nil {
		if name != "" && name != m[1] {
			return "", "", "", reasonName
		}
		name, stated = m[1], m[2]
		if npmPlainVersion.MatchString(stated) {
			if version != "" && version != stated {
				return "", "", "", reasonVersion
			}
			version, stated = stated, ""
		} else if !strings.HasPrefix(stated, "file:") && !strings.Contains(stated, "://") {
			return "", "", "", reasonKey
		}
	} else {
		stated, _, _ = strings.Cut(key, "(") // an address, as old versions write it
	}
	if !npmPlainName.MatchString(name) {
		return "", "", "", reasonName
	}
	if version != "" && !npmPlainVersion.MatchString(version) {
		return "", "", "", reasonVersion
	}
	address, ok := e.source(stated)
	if !ok {
		return "", "", "", reasonSource
	}
	return name, version, address, ""
}

// source is the one address of an entry; ok is false if there may be another.
func (e pnpmEntry) source(stated string) (address string, ok bool) {
	for key, value := range e.resolution {
		if text, isText := value.(string); key != "gitHosted" && (!isText || text == "") {
			return "", false
		}
	}
	if integrity := e.text("integrity"); integrity != "" && !integrityPattern.MatchString(integrity) {
		return "", false
	}
	switch strings.Join(slices.Sorted(maps.Keys(e.resolution)), " ") {
	case "integrity":
		return "", stated == ""
	case "tarball", "integrity tarball", "gitHosted tarball", "gitHosted integrity tarball":
		address = e.text("tarball")
		_, git := e.resolution["gitHosted"]
		if stated == "" && (git || strings.Contains(address, "tar.gz") || local(address)) {
			return "", false // pnpm may build it from a repository
		}
	case "directory type":
		if address = "file:" + e.text("directory"); e.text("type") != "directory" || !strings.HasPrefix(stated, "file:") || !local(address) {
			return "", false
		}
	case "commit repo type", "commit path repo type":
		if address = e.text("repo"); e.text("type") != "git" || stated == "" {
			return "", false
		}
	default:
		return "", false
	}
	u, err := url.Parse(address)
	if err != nil || !local(address) && u.Host == "" || strings.ContainsAny(address, "\\ ") {
		return "", false
	}
	if strings.HasPrefix(stated, "file:") || strings.Contains(stated, "://") {
		return address, bare(stated) == bare(address)
	}
	// An old key is the address without its scheme.
	_, short, _ := strings.Cut(address, "://")
	return address, stated == "" || strings.TrimSuffix(strings.TrimLeft(stated, "@/"), "/"+e.text("commit")) == strings.TrimSuffix(short, ".git")
}

// bare is an address without what pnpm adds to it in a key.
func bare(address string) string {
	address, _, _ = strings.Cut(strings.TrimPrefix(address, "git+"), "#")
	return strings.TrimPrefix(address, "file:./")
}

// pnpmAliases notes what is installed under another name than its own. dependencies are
// the mappings from names to versions or keys of packages, opaque the names of those
// whose key does not have it.
func (c *npmCollector) pnpmAliases(dependencies *yaml.Node, opaque map[string]string) {
	values, err := yamlMapping(dependencies)
	if err != nil {
		c.unclear(UnclearEntry{Raw: "dependencies", Reason: reasonKey})
	}
	for installed, value := range values {
		if value.Kind == yaml.MappingNode { // of the project: specifier and version
			fields, err := yamlMapping(value)
			if value = fields["version"]; err != nil || value == nil {
				c.unclear(UnclearEntry{Raw: installed, Reason: reasonKey})
				continue
			}
		}
		if value.Kind != yaml.ScalarNode {
			c.unclear(UnclearEntry{Raw: installed, Reason: reasonKey})
			continue
		}
		name := opaque[value.Value]
		if m := pnpmTarget.FindStringSubmatch(value.Value); m != nil && name == "" {
			name = m[1]
		}
		if name != "" && name != installed {
			c.unclear(UnclearEntry{Raw: installed + ": " + value.Value, Reason: reasonAlias, Name: name, Installed: installed})
		}
	}
}
