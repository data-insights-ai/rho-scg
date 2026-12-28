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

// NotRead is why a package of an ecosystem other than npm is not covered.
const NotRead = "declared private in " + policy.FileName + "; scg reads private registries of npm only"

// NoDigest is why a package is not covered whose registry has it without a sha512.
const NoDigest = "its private registry states no sha512, so there is nothing to compare with"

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

	// recorded are the registries the entries of the baseline were read from,
	// moved those that belong to another one now.
	recorded map[key]string
	moved    []selection.Change
	// names are the packages recorded as private, without their version: a pull
	// request that takes a declaration away does not make them public.
	names map[key]bool
	// hides: the baseline has a file of private packages.
	hides bool
	// foreign are those a lock file takes from elsewhere.
	foreign []selection.Change

	mu       sync.Mutex
	packages map[string]func() (document, error)
}

// New takes the declarations from rules; dir lies in the repository.
func New(rules policy.Policy, dir string) *Registries {
	dirs := repo.Upwards(dir)
	return &Registries{
		rules: rules, recorded: map[key]string{}, names: map[key]bool{}, packages: map[string]func() (document, error){},
		user: sync.OnceValues(func() (settings, error) { return userSettings(dirs[len(dirs)-1]) }),
	}
}

// Has reports whether a name, a reference or a declaration is about a private
// package, by the policy or by the baseline: the platform must not hear of it.
func (r *Registries) Has(ecosystem, declaration string) bool {
	if _, private := r.rules.PrivateRegistry(ecosystem, declaration); private {
		return true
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
					r.names[name] = true
				} else {
					was = ""
					public[name] = true
				}
				if _, seen := r.recorded[id]; seen {
					continue
				}
				r.recorded[id] = was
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
				r.names[name] = true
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
	for i, c := range changes {
		if registry, private := r.rules.PrivateRegistry(c.Ecosystem, c.Reference); private && c.Kind == "added" {
			changes[i].Reason = "declared private: 'scg update' records it only if " + registry + " has it"
		}
	}
	for _, m := range r.foreign {
		if !slices.ContainsFunc(changes, func(c selection.Change) bool {
			return c.Kind == "altered" && c.Ecosystem == m.Ecosystem && c.Reference == m.Reference
		}) {
			changes = append(changes, m)
		}
	}
	for _, m := range r.moved {
		if !slices.ContainsFunc(changes, func(c selection.Change) bool {
			return c.Kind == "removed" && c.Ecosystem == m.Ecosystem && c.Reference == m.Reference
		}) {
			changes = append(changes, m)
		}
	}
	return changes
}

// findForeign notes the private packages a lock file takes from the public registry,
// whatever is known of their digest, and those without a digest that it takes from
// another host than the declared one: somebody else's may have taken their place.
// It also notes the entries that are unclear: one may be private and not look so.
func (r *Registries) findForeign(files []*parser.WorkflowFile) {
	note := func(ecosystem, reference, where, reason string) {
		c := selection.Change{Kind: "altered", Ecosystem: ecosystem, Reference: reference, Where: where, Reason: "declared private, but the lock file " + reason}
		if !slices.Contains(r.foreign, c) {
			r.foreign = append(r.foreign, c)
		}
	}
	const fromPublic = "takes it from the public registry: a public package of the same name may have taken its place"
	for _, wf := range files {
		for _, t := range wf.Tools {
			registry, private := r.rules.PrivateRegistry(t.Ecosystem, t.Reference)
			if private && parser.PublicNPM(t.Host) && !parser.PublicNPM(parser.HostOf(registry)) {
				note(t.Ecosystem, t.Reference, wf.Path, fromPublic)
			}
		}
		for _, e := range wf.Unclear {
			if r.Refuses(e) {
				r.foreign = append(r.foreign, selection.Change{Kind: "altered", Ecosystem: string(api.EcoNPM), Reference: e.Raw, Where: wf.Path, Reason: notPlain + e.Reason})
			}
		}
		for _, u := range wf.Unsupported {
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
}

const notPlain = "not clear which package it is, which matters since " + policy.FileName + " declares private ones: "

// Refuses reports whether an entry of a lock file that is unclear matters: if there are
// private packages of npm it could be one of them.
func (r *Registries) Refuses(e parser.UnclearEntry) bool {
	npm := string(api.EcoNPM)
	if e.Name != "" {
		return r.Has(npm, e.Name) || r.Has(npm, e.Installed)
	}
	return slices.ContainsFunc(r.rules.Private, func(p policy.Private) bool { return strings.HasPrefix(p.Package, npm+":") })
}

// Foreign is the finding that a lock file takes a private package from elsewhere, nil if
// none does. Exclude has looked for it.
func (r *Registries) Foreign() error {
	var errs []error
	for _, c := range r.foreign {
		errs = append(errs, fmt.Errorf("%s: %s", c.Reference, c.Reason))
	}
	return errors.Join(errs...)
}

// Exclude moves the private packages scg cannot read to what is not covered.
func (r *Registries) Exclude(files []*parser.WorkflowFile) {
	r.findForeign(files)
	for _, wf := range files {
		wf.Tools = slices.DeleteFunc(wf.Tools, func(t parser.ToolRef) bool {
			registry, private := r.rules.PrivateRegistry(t.Ecosystem, t.Reference)
			if !private || registry != "" {
				return false
			}
			if u := (parser.UnsupportedRef{Ecosystem: t.Ecosystem, Raw: t.Reference, Reason: NotRead}); !slices.Contains(wf.Unsupported, u) {
				wf.Unsupported = append(wf.Unsupported, u)
			}
			return true
		})
	}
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
	references = slices.DeleteFunc(slices.Clone(references), func(ref string) bool { return s.registries.Has(string(s.ecosystem), ref) })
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
		return nil, fault.Operationalf("%s; nobody was asked about it", NotRead)
	case known && was != registry:
		return nil, fault.Operationalf("%s names another registry for it than the one it was recorded from; nobody was asked about it", policy.FileName)
	}
	at := strings.LastIndex(reference, "@")
	if at <= 0 {
		return nil, fault.Operationalf("%q names no version", reference)
	}
	name, version := reference[:at], reference[at+1:]
	doc, err := r.document(ctx, registry, name)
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
	registry, _ := r.rules.PrivateRegistry(string(api.EcoNPM), name)
	if registry == "" {
		return "", errors.New(NotRead)
	}
	doc, err := r.document(ctx, registry, name)
	if err != nil {
		return "", err
	}
	version := doc.Tags[tag]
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
		registry, _ := r.rules.PrivateRegistry(string(api.EcoNPM), name)
		if registry == "" {
			return
		}
		doc, err := r.document(ctx, registry, name)
		if err == nil {
			_, err = doc.digest(registry, name, version)
		}
		stated := parser.FileOf(doc.Versions[version].Dist.Tarball)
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
			if t.Ecosystem != string(api.EcoNPM) {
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
