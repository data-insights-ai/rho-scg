package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
)

// Private is a package, or a group of them, from a registry of one's own. The
// platform is never asked about it.
type Private struct {
	// Package is ecosystem:name. A name that ends in * stands for all that begin so,
	// one of a Go module for all below it.
	Package string `yaml:"package"`
	// Registry is where scg reads it: any for npm and Python, for an image that of its name. Without
	// one it is not checked.
	Registry string `yaml:"registry"`

	ecosystem, name string
	all             bool
}

const maxPrivate = 200

var (
	npmPattern    = regexp.MustCompile(`^(@[a-z0-9~._-]+/(\*|[a-z0-9~._-]+\*?)|[a-z0-9~_-][a-z0-9~._-]*\*?)$`)
	pypiPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\*?$`)
	dockerPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(:[0-9]+)?(/[a-z0-9][a-z0-9._-]*)*(/\*)?$`)
	goPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(/[a-z0-9._~-]+)*(/\*)?$`)
	cargoPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]*\*?$`)
	phpPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*/(\*|[a-z0-9][a-z0-9._-]*\*?)$`)
	hostPattern   = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*|\[[0-9a-f:]+\])(:[0-9]+)?$`)
	pathPattern   = regexp.MustCompile(`^(/[A-Za-z0-9~_@-][A-Za-z0-9~._@-]*)*/?$`)
	// clearReference are references whose name can be told without doubt, in small letters.
	clearReference = map[string]*regexp.Regexp{
		string(api.EcoNPM):      regexp.MustCompile(`^(@[a-z0-9~._-]+/)?[a-z0-9~._-]+(@[a-z0-9~._+-]*)?$`),
		string(api.EcoPyPI):     regexp.MustCompile(`^[a-z0-9._-]+(@[a-z0-9._+!-]*)?$`),
		string(api.EcoDocker):   regexp.MustCompile(`^[a-z0-9._-]+(:[0-9]+)?(/[a-z0-9._-]+)*(:[a-z0-9._-]+)?(@[a-z0-9]+:[a-f0-9]+)?$`),
		string(api.EcoGo):       regexp.MustCompile(`^[a-z0-9._~/-]+(@[a-z0-9.+-]*)?$`),
		string(api.EcoCargo):    regexp.MustCompile(`^[a-z0-9_-]+(@[a-z0-9.+-]*)?$`),
		string(api.EcoComposer): regexp.MustCompile(`^[a-z0-9._-]+/[a-z0-9._-]+(@[a-z0-9._+-]*)?$`),
	}
)

func readPrivate(entries []Private) ([]Private, error) {
	if len(entries) > maxPrivate {
		return nil, fmt.Errorf("private: more than %d entries", maxPrivate)
	}
	out := make([]Private, 0, len(entries))
	for i, p := range entries {
		eco, name, _ := strings.Cut(p.Package, ":")
		p.ecosystem, p.name = eco, PlainName(eco, name)
		pattern, known := map[api.Ecosystem]*regexp.Regexp{
			api.EcoNPM: npmPattern, api.EcoPyPI: pypiPattern, api.EcoDocker: dockerPattern, api.EcoGo: goPattern,
			api.EcoCargo: cargoPattern, api.EcoComposer: phpPattern,
		}[api.Ecosystem(eco)]
		if !known || !pattern.MatchString(p.name) {
			return nil, fmt.Errorf("private entry %d: package %q is not like npm:@acme/*, npm:acme-tool, pypi:acme-*, docker:registry.acme.example/*, go_module:github.com/acme, cargo:acme-* or composer:acme/*", i+1, p.Package)
		}
		if eco == string(api.EcoDocker) && !strings.Contains(p.name, "/") && strings.ContainsAny(p.name, ".:") {
			return nil, fmt.Errorf("private entry %d: %q names a registry without an image; %s/* stands for all of them", i+1, p.Package, p.Package)
		}
		if eco == string(api.EcoGo) {
			p.name = strings.TrimSuffix(p.name, "/*")
		}
		p.name, p.all = strings.CutSuffix(p.name, "*")
		var err error
		switch {
		case eco == string(api.EcoNPM), eco == string(api.EcoPyPI) && p.Registry != "":
			if p.Registry, err = RegistryAddress(p.Registry); err != nil {
				return nil, fmt.Errorf("private entry for %s: %w", p.Package, err)
			}
		case eco == string(api.EcoDocker) && p.Registry != "":
			if p.Registry, err = RegistryAddress(p.Registry); err != nil {
				return nil, fmt.Errorf("private entry for %s: %w", p.Package, err)
			}
			host, _ := ImageHost(p.name)
			if _, at, _ := strings.Cut(p.Registry, "://"); at != host+"/" {
				return nil, fmt.Errorf("private entry for %s: registry has to be https://%s, where its images come from", p.Package, host)
			}
		case p.Registry != "":
			return nil, fmt.Errorf("private entry for %s: scg reads private registries of npm, Python and images only; leave registry out, then these packages are listed as not checked", p.Package)
		}
		out = append(out, p)
	}
	return out, nil
}

// RegistryAddress returns the address in one form, so that it can be compared
// with the one a user has credentials for.
func RegistryAddress(address string) (string, error) {
	u, err := url.Parse(address)
	switch {
	case address == "":
		return "", errors.New("the address of the registry is missing")
	case err != nil || u.User != nil || u.Opaque != "" || strings.ContainsAny(address, `?#%\`) || !hostPattern.MatchString(strings.ToLower(u.Host)) || !pathPattern.MatchString(u.Path):
		return "", errors.New("registry is not a plain address like https://npm.acme.example/npm/")
	case u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback()):
		return "", errors.New("the address of the registry has to begin with https://")
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	}
	return u.Scheme + "://" + host + strings.TrimSuffix(u.Path, "/") + "/", nil
}

// DockerHub is the registry of images that name none.
const DockerHub = "docker.io"

var hubNames = []string{DockerHub, "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}

// ImageHost splits the name of an image into its registry and the rest, as Docker does.
func ImageHost(name string) (host, rest string) {
	first, rest, found := strings.Cut(name, "/")
	if !found || !strings.ContainsAny(first, ".:") && first != "localhost" {
		return DockerHub, name
	}
	if host = strings.TrimSuffix(strings.ToLower(first), ":443"); slices.Contains(hubNames, host) {
		host = DockerHub
	}
	return host, rest
}

// PlainName brings a name, or the beginning of a declaration, into the form in
// which names are compared, without a version. Unlike the registries it takes no notice of case: a
// name that is only spelled differently must not reach the platform.
func PlainName(ecosystem, s string) string {
	s = strings.ToLower(s)
	switch ecosystem {
	case string(api.EcoNPM):
		s = strings.TrimPrefix(strings.TrimPrefix(s, "npm:"), "/") // pnpm wrote /name@version
		if i := strings.Index(s, "@"); i > 0 {
			return s[:i]
		} else if i == 0 {
			name, _, _ := strings.Cut(s[1:], "@")
			return "@" + name
		}
	case string(api.EcoPyPI):
		if i := strings.IndexAny(s, "[<>=!~;@( ,"); i >= 0 {
			s = s[:i]
		}
		s = separator.ReplaceAllString(s, "-")
	case string(api.EcoGo):
		s, _, _ = strings.Cut(s, "@")
	case string(api.EcoCargo), string(api.EcoComposer): // what is not covered has a space there
		if i := strings.IndexAny(s, "@ "); i >= 0 {
			s = s[:i]
		}
		if ecosystem == string(api.EcoCargo) { // crates.io takes no notice of - and _ either
			s = strings.ReplaceAll(s, "_", "-")
		}
	case string(api.EcoDocker):
		host, rest := ImageHost(strings.TrimPrefix(s, "docker://"))
		if s = host + "/" + rest; host == DockerHub {
			s = strings.TrimPrefix(rest, "library/")
		}
		s, _, _ = strings.Cut(s, "@")
		if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") && strings.Contains(s, "/") || i > 0 && !strings.Contains(s, "/") {
			s = s[:i]
		}
	}
	return s
}

// matches takes a name in the form of PlainName. As in GOPRIVATE, an entry for Go
// stands for all below it too: github.com/acme/tool also for its version 2.
func (p Private) matches(name string) bool {
	return name == p.name || p.all && strings.HasPrefix(name, p.name) ||
		p.ecosystem == string(api.EcoGo) && strings.HasPrefix(name, p.name+"/")
}

// PrivateRegistry says whether a name or a reference is about a package the
// repository declares private, and at which registry scg may read it: none if it
// cannot. The first entry that matches counts.
//
// Anything else than name@version could contain a private name anywhere, as an
// address does. In an ecosystem with private packages it counts as private.
func (p Policy) PrivateRegistry(ecosystem, reference string) (registry string, private bool) {
	name := PlainName(ecosystem, reference)
	declares := false
	for _, e := range p.Private {
		if e.ecosystem != ecosystem {
			continue
		}
		declares = true
		if e.matches(name) {
			return e.Registry, true
		}
	}
	return "", declares && !Clear(ecosystem, reference)
}

// Clear reports whether a text is a name or a reference and nothing else, so that
// PlainName is what it is about.
func Clear(ecosystem, reference string) bool {
	form := clearReference[ecosystem]
	return form == nil || form.MatchString(strings.ToLower(reference))
}
