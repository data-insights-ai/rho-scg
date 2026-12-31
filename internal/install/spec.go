// Package install reads what somebody is about to install.
package install

import (
	"regexp"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/parser"
)

// Package is one thing to be installed.
type Package struct {
	Ecosystem api.Ecosystem
	Name      string
	// Version is exact, a tag of npm like next, or empty for the newest.
	Version string
	// Alias is the other name npm installs it under; Extras are PyPI's, as in
	// [standard].
	Alias, Extras string
	// Raw is what was written; Unclear why nothing can be said about it.
	Raw     string
	Unclear string
	// Local is a directory or file of one's own.
	Local bool
	// Integrity is what a lock file demands of the file, as npm writes it.
	// Address is where it comes from, if not from where the registry keeps it.
	Integrity, Address string
	// Dir is where a command of Commands would install it, as far as that is known.
	Dir string
	// Public: the lock file names a host of the public npm registry for it.
	Public bool
	// Entry is set for an entry of a lock file that is unclear. It is Unclear only where
	// there are private packages it matters to.
	Entry parser.UnclearEntry
}

// Reference is how the platform names it. Its version must be exact.
func (p Package) Reference() string { return p.Name + "@" + p.Version }

// Exact reports whether the version is one, not a tag and not missing.
func (p Package) Exact() bool {
	switch p.Ecosystem {
	case api.EcoNPM:
		return npmExact.MatchString(p.Version)
	case api.EcoCargo:
		return cargoExact.MatchString(p.Version)
	case api.EcoComposer:
		return composerExact.MatchString(p.Version) && !composerBranch.MatchString(p.Version)
	}
	return pypiExact.MatchString(p.Version)
}

var (
	npmName    = regexp.MustCompile(`^(@[a-zA-Z0-9~._-]+/)?[a-zA-Z0-9~._][a-zA-Z0-9~._-]*$`)
	npmExact   = regexp.MustCompile(`^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)
	npmTag     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]*$`)
	pypiName   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	pypiExtras = regexp.MustCompile(`^\[[a-zA-Z0-9._, -]*\]$`)
	pypiExact  = regexp.MustCompile(`^[0-9][0-9A-Za-z.!+-]*$`)
	separator  = regexp.MustCompile(`[-_.]+`)
)

const (
	notRegistry = "not from the public registry, so SCG cannot check it"
	aRange      = "names no exact version, so nobody knows yet which one it will be"
)

// Ecosystems are those whose packages can be checked before they are installed.
var Ecosystems = []api.Ecosystem{api.EcoNPM, api.EcoPyPI, api.EcoCargo, api.EcoComposer}

// Names lists them for a sentence.
const Names = "npm, pypi, cargo or composer"

// Parse reads one package as the package managers are given it.
func Parse(eco api.Ecosystem, raw string) Package {
	switch eco {
	case api.EcoPyPI:
		return parsePyPI(raw)
	case api.EcoCargo:
		return parseCargo(raw)
	case api.EcoComposer:
		return parseComposer(raw)
	}
	return parseNPM(raw)
}

func isLocal(raw string) bool {
	path := strings.TrimPrefix(raw, "file:")
	return path == "." || strings.HasPrefix(path, "./") || strings.HasPrefix(path, "../") || strings.HasPrefix(path, "/") || strings.HasPrefix(path, "~/") ||
		path == ".." || strings.HasPrefix(path, ".[") || path != raw
}

func parseNPM(raw string) Package {
	p := Package{Ecosystem: api.EcoNPM, Raw: raw}
	if p.Local = isLocal(raw); p.Local {
		p.Unclear = notRegistry
		return p
	}
	spec := strings.TrimPrefix(raw, "npm:")
	// alias@npm:name@version installs name under another one.
	if alias, target, ok := strings.Cut(spec, "@npm:"); ok {
		p.Alias, spec = alias, target
	}
	p.Name = spec
	if i := strings.LastIndex(spec, "@"); i > 0 {
		p.Name, p.Version = spec[:i], spec[i+1:]
	}
	switch {
	case strings.HasPrefix(p.Name, ".") || p.Alias != "" && !npmName.MatchString(p.Alias) || !npmName.MatchString(p.Name) || strings.Contains(p.Version, ":") || strings.Contains(p.Version, "/"):
		p.Unclear = notRegistry
	case p.Version == "" || p.Exact() || npmTag.MatchString(p.Version) && !strings.EqualFold(p.Version, "x"):
	default:
		p.Unclear = aRange
	}
	return p
}

func parsePyPI(raw string) Package {
	p := Package{Ecosystem: api.EcoPyPI, Raw: raw}
	if p.Local = isLocal(raw); p.Local {
		p.Unclear = notRegistry
		return p
	}
	spec, _, _ := strings.Cut(strings.TrimPrefix(raw, "pypi:"), ";") // a condition for an environment
	spec = strings.TrimSpace(spec)
	if strings.ContainsAny(spec, "/\\:") || strings.HasPrefix(spec, ".") {
		p.Unclear = notRegistry
		return p
	}
	end := strings.IndexAny(spec, "[=<>!~@ ")
	if end < 0 {
		end = len(spec)
	}
	name, rest := spec[:end], strings.TrimSpace(spec[end:])
	if strings.HasPrefix(rest, "[") { // extras are chosen from the same files
		extras, after, _ := strings.Cut(rest, "]")
		p.Extras, rest = extras+"]", strings.TrimSpace(after)
		if !pypiExtras.MatchString(p.Extras) {
			p.Unclear = notRegistry
			return p
		}
	}
	if !pypiName.MatchString(name) {
		p.Unclear = notRegistry
		return p
	}
	p.Name = strings.ToLower(separator.ReplaceAllString(name, "-"))
	if rest == "" || rest == "@latest" {
		return p
	}
	version, ok := strings.CutPrefix(rest, "==")
	if !ok {
		version, ok = strings.CutPrefix(rest, "@")
	}
	p.Version = strings.TrimSpace(version)
	if !ok || !p.Exact() {
		p.Version, p.Unclear = "", aRange
	}
	return p
}
