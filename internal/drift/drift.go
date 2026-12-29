// Package drift finds baseline entries whose reference now resolves to another
// digest.
package drift

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Entries counts the entries a baseline actually carries, so the
// report can say how much was compared rather than implying everything was.
func Entries(lf *manifest.Lockfile) int {
	n := 0
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			n += len(s.Tools)
		}
	}
	return n
}

// refs returns the distinct (ecosystem, reference) pairs in the
// lockfile along with how many entries each one covers.
func refs(lf *manifest.Lockfile) ([]lookup.Ref, map[lookup.Ref]int) {
	counts := make(map[lookup.Ref]int)
	var order []lookup.Ref
	for _, pipeline := range lf.Pipelines {
		for _, step := range pipeline.Steps {
			for _, tool := range step.Tools {
				u := lookup.Ref{Ecosystem: tool.Ecosystem, Reference: tool.Reference}
				if _, seen := counts[u]; !seen {
					order = append(order, u)
				}
				counts[u]++
			}
		}
	}
	return order, counts
}

// Entry is an entry of the baseline and what the platform says about it now.
type Entry struct {
	manifest.ToolEntry
	// LiveHash is what the reference resolves to, empty if nobody could say.
	LiveHash string
	// Unverified says why nobody could.
	Unverified string
}

// Verified: the reference still resolves to the recorded digest.
func (e Entry) Verified() bool { return e.Unverified == "" && e.LiveHash == e.Hash }

// Changed: it resolves to another one.
func (e Entry) Changed() bool {
	return e.Unverified == "" && e.LiveHash != "" && e.LiveHash != e.Hash
}

// Compare resolves each distinct reference once and compares every lockfile
// entry against the result. A failure concerns only its own entry; stale answers
// are neither a pass nor a detection. Notices never decide whether a check passes.
func Compare(
	ctx context.Context,
	lf *manifest.Lockfile,
	resolvers map[api.Ecosystem]resolver.Resolver,
	log *slog.Logger,
) (entries []Entry, notices []Notice) {
	refs, _ := refs(lf)
	resolved := lookup.Resolve(ctx, refs, resolvers, log)

	notices = Notices(refs, func(u lookup.Ref) *resolver.Resolution { return resolved[u].Resolution })
	for _, pipeline := range lf.Pipelines {
		for _, step := range pipeline.Steps {
			for _, tool := range step.Tools {
				e := Entry{ToolEntry: tool}
				switch got := resolved[lookup.Ref{Ecosystem: tool.Ecosystem, Reference: tool.Reference}]; {
				case got.Err != nil:
					e.Unverified = rootCause(got.Err).Error()
				case got.Stale:
					e.Unverified = fmt.Sprintf("platform data is stale (last confirmed %s ago); not verified", got.StaleAge.Round(time.Minute))
				case got.Resolution == nil || got.Resolution.Hash == "":
					e.Unverified = "the platform gave no digest"
				default:
					e.LiveHash = got.Resolution.Hash
				}
				entries = append(entries, e)
			}
		}
	}
	return entries, notices
}

// Findings are the changed entries, and a warning for each that could not be
// verified.
func Findings(entries []Entry) (results []Result, warnings []string) {
	for _, e := range entries {
		switch {
		case e.Changed():
			results = append(results, Result{
				Ecosystem:  e.Ecosystem,
				Reference:  e.Reference,
				LockedHash: e.Hash,
				LiveHash:   e.LiveHash,
				Detail: fmt.Sprintf(
					"ALERT: %s resolved to different digest. "+
						"Locked: %s, Live: %s. Possible tag hijack.",
					e.Reference,
					e.Hash[:min(len(e.Hash), 16)],
					e.LiveHash[:min(len(e.LiveHash), 16)],
				),
			})
		case !e.Verified():
			warnings = append(warnings, fmt.Sprintf("%s — %s", e.Reference, e.Unverified))
		}
	}
	return results, warnings
}

// Detect is Compare for callers that only need the findings.
func Detect(
	ctx context.Context,
	lf *manifest.Lockfile,
	resolvers map[api.Ecosystem]resolver.Resolver,
	log *slog.Logger,
) (results []Result, warnings []string, notices []Notice) {
	entries, notices := Compare(ctx, lf, resolvers, log)
	results, warnings = Findings(entries)
	return results, warnings, notices
}

// rootCause unwraps to the innermost error, skipping the nested "resolve X:"
// wrapping that would otherwise dominate the message.
func rootCause(err error) error {
	for {
		unwrapped := errors.Unwrap(err)
		if unwrapped == nil {
			return err
		}
		err = unwrapped
	}
}

// Notice is one unusual thing about how a dependency was published.
type Notice struct {
	Ecosystem string
	Reference string
	api.Notice
	// Source is whose policy judged it, empty without one. Accepted is the reason
	// of the exception that lets it pass, AcceptedBy who made it.
	Source, Accepted, AcceptedBy string
}

// Notices collects what the platform finds unusual about refs.
func Notices(refs []lookup.Ref, resolution func(lookup.Ref) *resolver.Resolution) []Notice {
	var out []Notice
	for _, u := range refs {
		if res := resolution(u); res != nil {
			for _, n := range res.Notices {
				out = append(out, Notice{Ecosystem: u.Ecosystem, Reference: u.Reference, Notice: n})
			}
		}
	}
	return out
}

// Result is an entry whose reference now resolves to another digest.
type Result struct {
	// Ecosystem is the dependency ecosystem.
	Ecosystem string

	// Reference is the mutable reference that drifted.
	Reference string

	// LockedHash is the hash recorded in the lockfile.
	LockedHash string

	// LiveHash is the hash from live resolution.
	LiveHash string

	// Detail is a human-readable description of the drift.
	Detail string
}
