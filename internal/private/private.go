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
	return r.recorded[key{ecosystem, declaration}] != "" || r.names[key{ecosystem, bare(declaration)}]
}

// bare is a reference or a declaration without its version.
func bare(declaration string) string {
	name, _, _ := strings.Cut(strings.ToLower(declaration), " ")
	if i := strings.LastIndex(name, "@"); i > 0 {
		name = name[:i]
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return name
}

// Remember takes in where the entries of a baseline were read. One that belongs
// to another registry now is not read there before somebody recorded it anew: the
// address comes from whoever opens a pull request.
func (r *Registries) Remember(lf *manifest.Lockfile) {
	for _, p := range lf.Pipelines {
		for _, n := range p.NotCovered {
			if p.Private {
				r.names[key{n.Ecosystem, bare(n.Declaration)}] = true
			}
		}
		for _, s := range p.Steps {
			for _, t := range s.Tools {
				id := key{t.Ecosystem, t.Reference}
				was, wasPrivate := strings.CutPrefix(t.Source, selection.PrivateSource)
				if wasPrivate {
					r.names[key{t.Ecosystem, bare(t.Reference)}] = true
				} else {
					was = ""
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
}

// Changes adds to the differences between project and baseline those that concern
// private registries.
func (r *Registries) Changes(changes []selection.Change) []selection.Change {
	for i, c := range changes {
		if registry, private := r.rules.PrivateRegistry(c.Ecosystem, c.Reference); private && c.Kind == "added" {
			changes[i].Reason = "declared private: 'scg update' records it only if " + registry + " has it"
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

// Exclude moves the private packages scg cannot read to what is not covered.
func (r *Registries) Exclude(files []*parser.WorkflowFile) {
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
