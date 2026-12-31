// Package advise says whether a package should be installed, before it is.
package advise

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/install"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/rules"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Platform is what is asked.
type Platform interface {
	Newest(ctx context.Context, ecosystem, name string) (string, error)
	ResolveBatch(ctx context.Context, refs []api.BatchRef) ([]api.BatchItem, error)
}

// Answer is the advice on one package.
type Answer struct {
	Package   install.Package `json:"-"`
	Ecosystem string          `json:"ecosystem"`
	// Reference is name@version, with the version that was checked.
	Reference   string    `json:"reference"`
	Hash        string    `json:"hash,omitempty"`
	PublishedAt time.Time `json:"published_at,omitzero"`
	rules.Verdict
	// Unchecked says why nothing is known. The action is ask then: it is
	// neither harmless nor a finding.
	Unchecked string `json:"unchecked,omitempty"`
}

// Advisor asks the platform and applies the policies.
type Advisor struct {
	Platform Platform
	Policies rules.Set
	// Private reads the packages the repository declares private. Without it they
	// are unchecked.
	Private *private.Registries
	// Again is how long to wait before asking once more about versions whose
	// history the platform is still reading.
	Again time.Duration
}

// Advise answers for every package, in their order. Nothing that goes wrong is
// an error of its own: it stands in the answers it concerns.
func (a Advisor) Advise(ctx context.Context, packages []install.Package) []Answer {
	out := make([]Answer, len(packages))
	var ask []int
	for i, p := range packages {
		out[i] = Answer{Package: p, Ecosystem: string(p.Ecosystem), Reference: p.Raw}
		if p.Unclear != "" {
			out[i].Uncheck(p.Unclear)
			continue
		}
		if _, own := a.Policies.OfRepository().PrivateRegistry(string(p.Ecosystem), p.Name); own {
			out[i] = a.advisePrivate(ctx, p)
			continue
		}
		// Packagist has v7.4.1 where Composer takes 7.4.1 too: it says how it is written.
		if !p.Exact() || p.Ecosystem == api.EcoComposer && p.Integrity == "" {
			name := p.Name
			if p.Version != "" {
				name = p.Reference()
			}
			version, err := a.Platform.Newest(ctx, string(p.Ecosystem), name)
			if errors.Is(err, platform.ErrNoPackage) {
				out[i].Verdict = a.Policies.Judge(policy.Facts{Ecosystem: string(p.Ecosystem), Reference: p.Name, NotFound: true}, time.Now())
				continue
			}
			if err != nil {
				out[i].Uncheck("SCG could not say which version is the newest: " + err.Error())
				continue
			}
			p.Version = version
			if !p.Exact() {
				out[i].Uncheck(fmt.Sprintf("the newest version is called %q, which SCG cannot look up", version))
				continue
			}
			out[i].Package = p
		}
		out[i].Reference = p.Reference()
		ask = append(ask, i)
	}
	if unknown := a.resolve(ctx, out, ask); len(unknown) > 0 && a.Again > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(a.Again):
			a.resolve(ctx, out, unknown)
		}
	}
	return out
}

// advisePrivate answers from the private registry. That it has the package does not
// say that the install takes it from there: only the digest in p, or a later
// Compare, does.
func (a Advisor) advisePrivate(ctx context.Context, p install.Package) Answer {
	out := Answer{Package: p, Ecosystem: string(p.Ecosystem), Reference: p.Raw}
	registry, _ := a.Policies.OfRepository().PrivateRegistry(out.Ecosystem, p.Name)
	switch {
	case registry == "":
		out.Uncheck(private.WhyNotRead(out.Ecosystem))
		return out
	case a.Private == nil:
		out.Uncheck("declared private in " + policy.FileName + "; only scg add can say whether the install would take it from " + registry)
		return out
	}
	if p.Public && p.Exact() && !parser.PublicNPM(parser.HostOf(registry)) {
		out.Reference = p.Reference()
		out.comparePrivate(a.Policies, registry, p)
		return out
	}
	if p.Ecosystem != api.EcoNPM {
		out.Uncheck("declared private in " + policy.FileName + "; before an install scg compares private packages of npm only, 'scg check' compares this one afterwards")
		return out
	}
	var res *resolver.Resolution
	var err error
	if !p.Exact() {
		p.Version, err = a.Private.Newest(ctx, p.Name, cmp.Or(p.Version, "latest"))
		if err == nil && !p.Exact() {
			out.Uncheck(fmt.Sprintf("the newest version is called %q, which is no version", p.Version))
			return out
		}
	}
	if err == nil {
		out.Package, out.Reference = p, p.Reference()
		res, err = a.Private.Resolve(ctx, out.Ecosystem, out.Reference)
	}
	switch {
	case errors.Is(err, private.ErrNotFound):
		out.judge(a.Policies, policy.Facts{Ecosystem: out.Ecosystem, Reference: out.Reference, Registry: registry, NotFound: true}, time.Now())
		for i := range out.Reasons {
			out.Reasons[i].Detail = err.Error()
		}
		out.Action = policy.Worse(out.Action, policy.Ask) // whatever is allowed of public packages
		return out
	case err != nil:
		out.Uncheck(err.Error())
		return out
	}
	out.Hash = res.Hash
	out.comparePrivate(a.Policies, registry, p)
	return out
}

// comparePrivate judges the file p would install by what the private registry has.
func (a *Answer) comparePrivate(policies rules.Set, registry string, p install.Package) {
	other := policy.Facts{Ecosystem: a.Ecosystem, Reference: a.Reference, Registry: registry, OtherFile: true}
	if p.Public && !parser.PublicNPM(parser.HostOf(registry)) {
		a.judge(policies, other, time.Now()) // whatever its registry says or lacks
		return
	}
	if a.Hash == "" {
		return // the answer says why already
	}
	same, comparable := sameFile(p, a.Hash)
	if p.Unclear != "" || !comparable {
		a.Uncheck("which file would be installed is not known, so it may be a public package of the same name")
		return
	}
	other.OtherFile = !same
	a.judge(policies, other, time.Now())
}

// resolve fills in the answers at indexes and returns those whose history the
// platform does not know yet.
func (a Advisor) resolve(ctx context.Context, out []Answer, indexes []int) (unknown []int) {
	if len(indexes) == 0 {
		return nil
	}
	refs := make([]api.BatchRef, 0, len(indexes))
	for _, i := range indexes {
		refs = append(refs, api.BatchRef{Ecosystem: out[i].Ecosystem, Reference: out[i].Reference})
	}
	items, err := a.Platform.ResolveBatch(ctx, refs)
	found := make(map[api.BatchRef]api.BatchItem, len(items))
	for _, item := range items {
		found[api.BatchRef{Ecosystem: item.Ecosystem, Reference: item.Reference}] = item
	}
	now := time.Now()
	for n, i := range indexes {
		item, ok := found[refs[n]]
		facts := policy.Facts{Ecosystem: out[i].Ecosystem, Reference: out[i].Reference, PublishedAt: item.PublishedAt, Notices: cleaned(item.Notices)}
		same, comparable := sameFile(out[i].Package, item.Hash)
		facts.OtherFile = comparable && !same
		switch {
		case !ok && err != nil:
			out[i].Uncheck("SCG could not check it: " + err.Error())
		case !ok:
			out[i].Uncheck("SCG gave no answer for it")
		case item.Code == api.CodeNotFound:
			facts.NotFound = true
			out[i].judge(a.Policies, facts, now)
		case item.Error != "":
			out[i].Uncheck("SCG could not check it: " + item.Error)
		case item.Hash == "":
			out[i].judge(a.Policies, facts, now)
			out[i].Uncheck("SCG gave no digest for it")
		case item.Stale:
			out[i].Uncheck("its registry could not be asked just now; what SCG knows is too old to rely on")
		case !comparable && out[i].Package.Address != "":
			out[i].Uncheck("it comes from " + out[i].Package.Address + ", without a digest to compare")
		default:
			out[i].Hash, out[i].PublishedAt = item.Hash, item.PublishedAt
			out[i].judge(a.Policies, facts, now)
			if item.PublishedAt.IsZero() {
				unknown = append(unknown, i)
			}
		}
	}
	return unknown
}

// sameFile compares what the lock file demands with what the registry published.
func sameFile(p install.Package, published string) (same, comparable bool) {
	if p.Integrity == "" {
		return false, false
	}
	if p.Ecosystem == api.EcoCargo || p.Ecosystem == api.EcoComposer { // each has one kind of digest
		return p.Integrity == published, published != ""
	}
	demanded, known := parser.SHA512Digests(p.Integrity), parser.SHA512Digests(published)
	if len(demanded) == 0 || len(known) == 0 {
		return p.Integrity == published, p.Integrity == published
	}
	for _, d := range demanded {
		if !slices.Contains(known, d) {
			return false, true
		}
	}
	return true, true
}

func (a *Answer) judge(p rules.Set, f policy.Facts, now time.Time) {
	a.Verdict, a.Unchecked = p.Judge(f, now), ""
}

// Compare changes the answer if p, the package as it would be installed, is
// another file than the one the answer is about.
func (a *Answer) Compare(policies rules.Set, p install.Package) {
	if registry, own := policies.OfRepository().PrivateRegistry(a.Ecosystem, a.Package.Name); own {
		a.comparePrivate(policies, registry, p)
		return
	}
	if slices.ContainsFunc(a.Reasons, func(r record.Reason) bool { return r.Rule == policy.RuleNotFound }) {
		return // the public registry has no file to compare with, as the answer says already
	}
	switch same, comparable := sameFile(p, a.Hash); {
	case p.Unclear != "":
		a.Uncheck(p.Unclear)
	case comparable && !same:
		other := policies.Judge(policy.Facts{Ecosystem: a.Ecosystem, Reference: a.Reference, PublishedAt: a.PublishedAt, OtherFile: true}, time.Now())
		for _, r := range other.Reasons {
			if r.Rule == policy.RuleOtherFile {
				a.Reasons = append(a.Reasons, r)
				a.Action = policy.Worse(a.Action, r.Action)
			}
		}
	case !comparable && p.Address != "":
		a.Uncheck("it comes from " + p.Address + ", without a digest to compare")
	}
}

// Uncheck takes an "allow" back: why says what stands against it. What the policy
// refuses already stays refused.
func (a *Answer) Uncheck(why string) {
	a.Action, a.Unchecked = policy.Worse(a.Action, policy.Ask), why
}

// maxDetail is how much of a notice is passed on.
const maxDetail = 300

// cleaned: the details quote names that a publisher chose, and end up on a
// terminal or in front of an AI agent.
func cleaned(notices []api.Notice) []api.Notice {
	out := make([]api.Notice, 0, len(notices))
	for _, n := range notices {
		n.Detail = strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return -1
		}, n.Detail)
		if len(n.Detail) > maxDetail {
			n.Detail = strings.ToValidUTF8(n.Detail[:maxDetail], "") + "…"
		}
		out = append(out, n)
	}
	return out
}

// Explain says in words what stands against installing the packages.
func Explain(answers []Answer) string {
	var b strings.Builder
	for _, a := range answers {
		if a.Unchecked != "" {
			_, _ = fmt.Fprintf(&b, "%s: %s.\n", a.Reference, a.Unchecked)
		}
		for _, r := range a.Reasons {
			if r.Action != policy.Allow {
				_, _ = fmt.Fprintf(&b, "%s: %s: %s%s.\n", a.Reference, r.Rule, r.Detail, rules.Of(r.Source))
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// Strictest is the action that follows from all answers, and whether one of
// them could not be given.
func Strictest(answers []Answer) (action policy.Action, unchecked bool) {
	action = policy.Allow
	for _, a := range answers {
		action = policy.Worse(action, a.Action)
		unchecked = unchecked || a.Unchecked != ""
	}
	return action, unchecked
}
