// Package private reads the packages a repository declares private at their own
// registry. The platform is never asked about them.
package private

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/repo"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/resolver"
)

var (
	// ErrNotFound means the private registry does not have the package: one of
	// this name from elsewhere is not the declared one.
	ErrNotFound = errors.New("not in the private registry")
	// ErrNoDigest means the registry states no sha512 to compare with.
	ErrNoDigest = errors.New("no sha512 in the private registry")
)

// failure has a text that stands for itself; reports show the innermost error.
type failure struct {
	kind error
	text string
}

func (f *failure) Error() string        { return f.text }
func (f *failure) Is(target error) bool { return target == f.kind }

// NotRead is why a package is not covered whose registry is not read.
const NotRead = "declared private in " + policy.FileName + "; scg reads private registries of npm, Python and images only"

// NoRegistry is why one is not covered that scg could read.
const NoRegistry = "declared private in " + policy.FileName + " without a registry, so there is nothing to compare with"

// NoHash is why a private package in a requirements file is not covered.
const NoHash = "declared private in " + policy.FileName + ", but there is no --hash: pip may take a package of this name from PyPI"

// WhyNotRead is the reason for a private package without a registry.
func WhyNotRead(ecosystem string) string {
	if ecosystem == docker || ecosystem == pypi {
		return NoRegistry
	}
	return NotRead
}

// NoDigest is why a package is not covered whose registry has it without a sha512.
const NoDigest = "its private registry states no sha512 (Python: no sha256), so there is nothing to compare with"

// Undeclared is what to do about a package of one's own that no public registry has.
const Undeclared = "if it is your own, declare it as private in " + policy.FileName

// Mark begins the reason in the private record for what is private and not covered:
// public packages stand there as well.
const Mark = "private: "

// unread is where such a package was recorded from.
const unread = "a registry that was not read"

type key struct{ ecosystem, reference string }

// Registries are the private registries of a repository.
type Registries struct {
	rules policy.Policy
	user  func() (settings, error)
	// dockerUser is the same of Docker.
	dockerUser func() (dockerUser, error)
	// pythonUser is the same of pip and uv.
	pythonUser func() (pythonUser, error)

	// npm: the policy declares private packages of npm.
	npm bool
	// recorded are the registries the entries of the baseline were read from,
	// moved those that belong to another one now.
	recorded map[key]string
	// digests are those recorded of private packages.
	digests map[key]string
	moved   []selection.Change
	// names are the packages recorded as private, without their version: a pull
	// request that takes a declaration away does not make them public.
	names map[key]bool
	// hides: the baseline has a file of private packages.
	hides bool
	// ecosystems are those of the packages recorded as private.
	ecosystems map[string]bool
	// foreign are those a lock file takes from elsewhere.
	foreign []selection.Change

	mu       sync.Mutex
	packages map[string]*reading
	images   map[string]*image   // by reference
	projects map[string]*project // of Python, by address
	read     atomic.Int64        // bytes of all answers
}

// New takes the declarations from rules; dir lies in the repository.
func New(rules policy.Policy, dir string) *Registries {
	dirs := repo.Upwards(dir)
	return &Registries{
		rules: rules, npm: slices.ContainsFunc(rules.Private, func(p policy.Private) bool { return strings.HasPrefix(p.Package, npm+":") }), recorded: map[key]string{}, names: map[key]bool{}, ecosystems: map[string]bool{}, packages: map[string]*reading{}, images: map[string]*image{}, projects: map[string]*project{}, digests: map[key]string{},
		user:       sync.OnceValues(func() (settings, error) { return userSettings(dirs[len(dirs)-1]) }),
		pythonUser: sync.OnceValues(func() (pythonUser, error) { return pythonSettings(dirs[len(dirs)-1]) }),
		dockerUser: sync.OnceValues(func() (dockerUser, error) { return dockerSettings(dirs[len(dirs)-1]) }),
	}
}

// Has reports whether a name, a reference or a declaration is about a private
// package, by the policy or by the baseline: the platform must not hear of it.
func (r *Registries) Has(ecosystem, declaration string) bool {
	if _, private := r.rules.PrivateRegistry(ecosystem, declaration); private {
		return true
	}
	if r.ecosystems[ecosystem] && !policy.Clear(ecosystem, declaration) {
		return true // as where they are declared
	}
	return r.recorded[key{ecosystem, declaration}] != "" || r.names[key{ecosystem, policy.PlainName(ecosystem, declaration)}]
}

// Remember takes in where the entries of a baseline were read. One that belongs
// to another registry now is not read there before somebody recorded it anew: the
// address comes from whoever opens a pull request.
func (r *Registries) Remember(lf *manifest.Lockfile) {
	public := map[key]bool{} // the names of those recorded from the public registry
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			for _, t := range s.Tools {
				id, name := key{t.Ecosystem, t.Reference}, key{t.Ecosystem, policy.PlainName(t.Ecosystem, t.Reference)}
				was, wasPrivate := strings.CutPrefix(t.Source, selection.PrivateSource)
				if wasPrivate {
					r.names[name], r.ecosystems[t.Ecosystem] = true, true
				} else {
					was = ""
					public[name] = true
				}
				if _, seen := r.recorded[id]; seen {
					continue
				}
				r.recorded[id] = was
				if wasPrivate {
					r.digests[id] = t.Hash
				}
				if now, isPrivate := r.rules.PrivateRegistry(t.Ecosystem, t.Reference); was != now {
					from, to := was, now
					if !wasPrivate {
						from = "the public registry"
					}
					if !isPrivate {
						to = "no private registry for it"
					} else if now == "" {
						to = "a private one that scg does not read"
					}
					r.moved = append(r.moved, selection.Change{
						Kind: "moved", Ecosystem: t.Ecosystem, Reference: t.Reference, Where: policy.FileName,
						Reason: fmt.Sprintf("recorded from %s, but %s names %s", from, policy.FileName, to),
					})
				}
			}
		}
	}
	r.rememberUncovered(lf, public)
}

// rememberUncovered does the same for private packages without a digest: once the
// policy no longer declares them, nothing else says that they are private. A name in
// public is not: what is not covered is marked if it only may contain a private one.
func (r *Registries) rememberUncovered(lf *manifest.Lockfile, public map[key]bool) {
	for _, p := range lf.Pipelines {
		r.hides = r.hides || p.Private
		for _, n := range p.NotCovered {
			if !strings.HasPrefix(n.Reason, Mark) {
				continue
			}
			if name := (key{n.Ecosystem, policy.PlainName(n.Ecosystem, n.Declaration)}); !public[name] {
				r.names[name], r.ecosystems[n.Ecosystem] = true, true
			}
			reference, _, _ := strings.Cut(n.Declaration, " ")
			id := key{n.Ecosystem, reference}
			if _, seen := r.recorded[id]; seen {
				continue
			}
			r.recorded[id] = unread
			if _, private := r.rules.PrivateRegistry(n.Ecosystem, n.Declaration); !private {
				r.moved = append(r.moved, selection.Change{
					Kind: "moved", Ecosystem: n.Ecosystem, Reference: reference, Where: policy.FileName,
					Reason: "recorded as private, but " + policy.FileName + " does not declare it any more",
				})
			}
		}
	}
}

// Changes adds to the differences between project and baseline those that concern
// private registries.
func (r *Registries) Changes(changes []selection.Change) []selection.Change {
	type id struct{ kind, ecosystem, reference string }
	said := make(map[id]bool, len(changes))
	for i, c := range changes {
		said[id{c.Kind, c.Ecosystem, c.Reference}] = true
		if registry, private := r.rules.PrivateRegistry(c.Ecosystem, c.Reference); private && c.Kind == "added" {
			changes[i].Reason = "declared private: 'scg update' records it only if " + registry + " has it"
		}
	}
	for _, m := range r.foreign {
		if !said[id{"altered", m.Ecosystem, m.Reference}] {
			changes = append(changes, m)
		}
	}
	for _, m := range r.moved {
		if !said[id{"removed", m.Ecosystem, m.Reference}] {
			changes = append(changes, m)
		}
	}
	return changes
}

// findForeign notes the private packages a lock file takes from the public registry,
// whatever is known of their digest, and those without a digest that it takes from
// another host than the declared one: somebody else's may have taken their place.
// It also notes the entries that are unclear: one may be private and not look so.
func (r *Registries) findForeign(ctx context.Context, files []*parser.WorkflowFile) error {
	noted := map[selection.Change]bool{}
	note := func(ecosystem, reference, where, reason string) {
		c := selection.Change{Kind: "altered", Ecosystem: ecosystem, Reference: reference, Where: where, Reason: "declared private, but the lock file " + reason}
		if !noted[c] {
			noted[c] = true
			r.foreign = append(r.foreign, c)
		}
	}
	const fromPublic = "takes it from the public registry: a public package of the same name may have taken its place"
	for _, wf := range files {
		for _, t := range wf.Tools {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			registry, private := r.rules.PrivateRegistry(t.Ecosystem, t.Reference)
			// Cargo.lock and composer.lock say from where, and parser has only what is
			// from the public one among the tools.
			public := t.Ecosystem == string(api.EcoCargo) || t.Ecosystem == string(api.EcoComposer) ||
				parser.PublicNPM(t.Host) && !parser.PublicNPM(parser.HostOf(registry))
			if private && public {
				note(t.Ecosystem, t.Reference, wf.Path, fromPublic)
			}
			if private && t.Ecosystem == pypi {
				if other := r.otherPython(ctx, t, registry); other != "" {
					note(t.Ecosystem, t.Reference, wf.Path, other)
				}
			}
		}
		for _, e := range wf.Unclear {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if name, why := r.concerns(e); why != "" {
				r.foreign = append(r.foreign, selection.Change{Kind: "unclear", Ecosystem: npm, Reference: e.Raw, Where: wf.Path, Reason: e.Reason + why, Name: name})
			}
		}
		for _, u := range wf.Unsupported {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if _, private := r.rules.PrivateRegistry(u.Ecosystem, u.Public); private && u.Public != "" {
				note(u.Ecosystem, u.Public, wf.Path, fromPublic)
			}
			if u.Tool != nil {
				if registry, private := r.rules.PrivateRegistry(u.Ecosystem, u.Tool.Name); private {
					if other := r.otherPython(ctx, *u.Tool, registry); other != "" {
						note(u.Ecosystem, u.Tool.Reference, wf.Path, other)
					}
				}
			}
			if u.Name == "" || u.Local {
				continue // no package of npm, or unclear
			}
			registry, private := r.rules.PrivateRegistry(u.Ecosystem, u.Name)
			host := parser.HostOf(registry)
			switch {
			case !private || parser.PublicNPM(u.Host) && parser.PublicNPM(host):
			case parser.PublicNPM(u.Host):
				note(u.Ecosystem, u.Name, wf.Path, fromPublic)
			case registry != "" && u.Host != host:
				note(u.Ecosystem, u.Name, wf.Path, "does not take it from the declared registry, and has no digest to compare")
			}
		}
	}
	return nil
}

const npm = string(api.EcoNPM)

// Refuses reports whether an entry of a lock file that is unclear matters.
func (r *Registries) Refuses(e parser.UnclearEntry) bool {
	_, why := r.concerns(e)
	return why != ""
}

// concerns says why an entry of a lock file that is unclear matters, if it does: it
// could be a private package. name is the private one, if it states any.
func (r *Registries) concerns(e parser.UnclearEntry) (name, why string) {
	const declared = ", which matters since " + policy.FileName + " declares private packages"
	if e.Name == "" {
		if r.npm {
			return "", declared
		}
		return "", ""
	}
	for _, name := range []string{e.Name, e.Installed} {
		if _, private := r.rules.PrivateRegistry(npm, name); private {
			return name, declared
		}
		if r.Has(npm, name) {
			return name, ", which matters since " + name + " is recorded as private"
		}
	}
	return "", ""
}

// Foreign is the finding that a lock file takes a private package from elsewhere, nil if
// none does. Exclude has looked for it.
func (r *Registries) Foreign() error {
	var errs []error
	for _, c := range r.foreign {
		reason := c.Reason
		if c.Kind == "unclear" {
			reason = "not clear which package it is: " + reason
		}
		errs = append(errs, fmt.Errorf("%s: %s", c.Reference, reason))
	}
	return errors.Join(errs...)
}

// Exclude moves the private packages scg cannot read to what is not covered.
func (r *Registries) Exclude(ctx context.Context, files []*parser.WorkflowFile) error {
	if err := r.findForeign(ctx, files); err != nil {
		return fault.Operationalf("compare the project with the private packages: %w", err)
	}
	for _, wf := range files {
		for _, u := range wf.Unsupported {
			r.announce(u.Name, u.Version)
		}
		r.takeIn(wf)
		listed, python, unhashed := map[string]bool{}, map[string]bool{}, map[string]bool{}
		digests := map[string][]string{} // of all that stand there for a Python package
		for _, t := range wf.Tools {
			if t.Ecosystem == pypi {
				digests[t.Reference] = append(digests[t.Reference], t.SHA256...)
			}
			if t.Ecosystem == pypi && t.Index == "" && len(t.SHA256) == 0 {
				unhashed[t.Reference] = true // also if another line has a digest: either may count
			}
		}
		wf.Tools = slices.DeleteFunc(wf.Tools, func(t parser.ToolRef) bool {
			if t.Ecosystem == pypi {
				if python[t.Reference] {
					return true // from two sources, which findForeign has compared
				}
				python[t.Reference] = true
			}
			registry, private := r.rules.PrivateRegistry(t.Ecosystem, t.Reference)
			reason := WhyNotRead(t.Ecosystem)
			switch {
			case !private:
				return false
			case registry != "" && t.Ecosystem == pypi && unhashed[t.Reference]:
				reason = NoHash
			case registry != "":
				return false
			}
			if id := t.Ecosystem + ":" + t.Reference; !listed[id] {
				listed[id] = true
				wf.Unsupported = append(wf.Unsupported, parser.UnsupportedRef{Ecosystem: t.Ecosystem, Raw: t.Reference, Reason: reason})
			}
			return true
		})
		for i, t := range wf.Tools {
			if t.Ecosystem == pypi {
				wf.Tools[i].SHA256 = digests[t.Reference]
			}
		}
	}
	return nil
}

// takeIn makes tools of the Python packages from the index they are declared to come from.
func (r *Registries) takeIn(wf *parser.WorkflowFile) {
	wf.Unsupported = slices.DeleteFunc(wf.Unsupported, func(u parser.UnsupportedRef) bool {
		if u.Tool == nil {
			return false
		}
		registry, _ := r.rules.PrivateRegistry(u.Ecosystem, u.Tool.Name)
		if from, err := policy.RegistryAddress(u.Tool.Index); registry == "" || err != nil || from != registry {
			return false
		}
		step := parser.StepDef{Name: u.Tool.StepName, Job: u.Tool.JobName}
		if !slices.Contains(wf.Steps, step) {
			wf.Steps = append(wf.Steps, step)
		}
		wf.Tools = append(wf.Tools, *u.Tool)
		return true
	})
}

// Wrap has each resolver answer for public packages only.
func (r *Registries) Wrap(public map[api.Ecosystem]resolver.Resolver) map[api.Ecosystem]resolver.Resolver {
	out := make(map[api.Ecosystem]resolver.Resolver, len(public))
	for eco, p := range public {
		out[eco] = &split{registries: r, public: p, ecosystem: eco}
	}
	return out
}

// split asks the private registry or the platform, never both.
type split struct {
	registries *Registries
	public     resolver.Resolver
	ecosystem  api.Ecosystem
}

func (s *split) Ecosystem() api.Ecosystem { return s.ecosystem }

func (s *split) Resolve(ctx context.Context, reference string) (*resolver.Resolution, error) {
	if s.registries.Has(string(s.ecosystem), reference) {
		return s.registries.Resolve(ctx, string(s.ecosystem), reference)
	}
	return s.public.Resolve(ctx, reference)
}

func (s *split) Prefetch(ctx context.Context, references []string) error {
	p, ok := s.public.(interface {
		Prefetch(ctx context.Context, references []string) error
	})
	references = slices.DeleteFunc(slices.Clone(references), func(ref string) bool {
		if !s.registries.Has(string(s.ecosystem), ref) {
			return false
		}
		if name, version, ok := strings.CutLast(ref, "@"); ok && s.ecosystem == api.EcoNPM {
			s.registries.announce(name, version)
		}
		return true
	})
	if !ok || len(references) < 2 {
		return nil
	}
	return p.Prefetch(ctx, references)
}

func (s *split) Freshness(reference string) (bool, time.Duration) {
	if f, ok := s.public.(resolver.FreshnessReporter); ok && !s.registries.Has(string(s.ecosystem), reference) {
		return f.Freshness(reference)
	}
	return false, 0 // read just now
}

// Answered is what the platform said about reference: nothing about a private one.
func (s *split) Answered(reference string) *resolver.Resolution {
	if a, ok := s.public.(interface {
		Answered(reference string) *resolver.Resolution
	}); ok {
		return a.Answered(reference)
	}
	return nil
}

// Resolve reads the digest of name@version at its private registry.
func (r *Registries) Resolve(ctx context.Context, ecosystem, reference string) (*resolver.Resolution, error) {
	registry, private := r.rules.PrivateRegistry(ecosystem, reference)
	was, known := r.recorded[key{ecosystem, reference}]
	switch {
	case !private:
		return nil, fault.Operationalf("recorded as private, but %s does not declare it any more; nobody was asked about it", policy.FileName)
	case registry == "":
		return nil, fault.Operationalf("%s; nobody was asked about it", WhyNotRead(ecosystem))
	case known && was != registry:
		return nil, fault.Operationalf("%s names another registry for it than the one it was recorded from; nobody was asked about it", policy.FileName)
	}
	if ecosystem == docker {
		digest, err := r.imageDigestAt(ctx, registry, reference)
		if err != nil {
			return nil, err
		}
		return &resolver.Resolution{
			Original: reference, Hash: digest, Algorithm: "sha256", Canonical: reference + "@" + digest,
			Source: selection.PrivateSource + registry, ResolvedAt: time.Now(),
		}, nil
	}
	name, version, ok := strings.CutLast(reference, "@")
	if !ok || name == "" {
		return nil, fault.Operationalf("%q names no version", reference)
	}
	if ecosystem == pypi {
		has, err := r.pythonRelease(ctx, registry, name, version)
		if err != nil {
			return nil, err
		}
		digest := r.digests[key{ecosystem, reference}] // a file added since changes nothing
		if !slices.Contains(has, digest) {
			digest = has[0]
		}
		return &resolver.Resolution{
			Original: reference, Hash: digest, Algorithm: "sha256", Canonical: reference + "@" + digest,
			Source: selection.PrivateSource + registry, ResolvedAt: time.Now(),
		}, nil
	}
	doc, err := r.document(ctx, registry, name, want{version: version})
	if err != nil {
		return nil, err
	}
	digest, err := doc.digest(registry, name, version)
	if err != nil {
		return nil, err
	}
	return &resolver.Resolution{
		Original: reference, Hash: digest, Algorithm: "sha512", Canonical: reference + "@" + digest,
		Source: selection.PrivateSource + registry, ResolvedAt: time.Now(),
	}, nil
}

// Newest is the version npm would install of a private package under a tag.
func (r *Registries) Newest(ctx context.Context, name, tag string) (string, error) {
	registry, _ := r.rules.PrivateRegistry(npm, name)
	if registry == "" {
		return "", errors.New(NotRead)
	}
	doc, err := r.document(ctx, registry, name, want{tag: tag})
	if err != nil {
		return "", err
	}
	version := doc.tags[tag]
	if version == "" {
		return "", &failure{ErrNotFound, fmt.Sprintf("%s has no version of %s called %q", registry, name, tag)}
	}
	return version, nil
}

// CompareAddresses compares, where there is no digest to compare, the address in a lock
// file with the one the declared registry states: others may have packages on its host.
func (r *Registries) CompareAddresses(ctx context.Context, files []*parser.WorkflowFile) error {
	var findings, unknown []error
	compare := func(name, version, file string) {
		registry, _ := r.rules.PrivateRegistry(npm, name)
		if registry == "" {
			return
		}
		doc, err := r.document(ctx, registry, name, want{version: version})
		if err == nil {
			_, err = doc.digest(registry, name, version)
		}
		stated := parser.FileOf(doc.versions[version].Dist.Tarball)
		switch {
		case errors.Is(err, ErrNotFound):
			findings = append(findings, err)
		case err != nil && !errors.Is(err, ErrNoDigest):
			unknown = append(unknown, err)
		case file == "" || stated == "":
			unknown = append(unknown, fault.Operationalf("%s@%s is not verified: there is no digest, and the lock file or %s states no address to compare", name, version, registry))
		case file != stated:
			findings = append(findings, fmt.Errorf("%s@%s: there is no digest to compare, and the address in the lock file is not the file %s has: another package may have taken its place", name, version, registry))
		}
	}
	for _, wf := range files {
		for _, t := range wf.Tools {
			if t.Ecosystem != npm {
				continue
			}
			if _, private := r.rules.PrivateRegistry(t.Ecosystem, t.Reference); !private {
				continue
			}
			if _, err := r.Resolve(ctx, t.Ecosystem, t.Reference); errors.Is(err, ErrNoDigest) {
				compare(t.Name, t.Version, t.File)
			}
		}
		for _, u := range wf.Unsupported {
			if u.Name != "" && !u.Local {
				compare(u.Name, u.Version, u.File)
			}
		}
	}
	if len(findings) > 0 {
		return errors.Join(findings...)
	}
	return errors.Join(unknown...)
}

// HidesUncovered: a declaration that is not covered can contain a private name in
// any form, in an address or an option. If there are private packages, or the baseline
// has some, none is shown to the platform.
func (r *Registries) HidesUncovered() bool { return len(r.rules.Private) > 0 || r.hides }
