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

// Detect resolves each distinct reference once and
// compares every lockfile entry against the result. Per-reference failures
// become warnings rather than aborting the run; stale answers are reported
// separately because they are neither a pass nor a detection.
func Detect(
	ctx context.Context,
	lf *manifest.Lockfile,
	resolvers map[api.Ecosystem]resolver.Resolver,
	log *slog.Logger,
) ([]Result, []string) {
	refs, _ := refs(lf)
	resolved := lookup.Resolve(ctx, refs, resolvers, log)

	var results []Result
	var warnings []string

	for _, pipeline := range lf.Pipelines {
		for _, step := range pipeline.Steps {
			for _, tool := range step.Tools {
				u := lookup.Ref{Ecosystem: tool.Ecosystem, Reference: tool.Reference}
				got := resolved[u]

				if got.Err != nil {
					warnings = append(warnings, fmt.Sprintf("%s — %s", tool.Reference, rootCause(got.Err)))
					continue
				}
				if got.Stale {
					warnings = append(warnings, fmt.Sprintf(
						"%s — platform data is stale (last confirmed %s ago); not verified",
						tool.Reference, got.StaleAge.Round(time.Minute)))
					continue
				}

				if got.Resolution.Hash != tool.Hash {
					results = append(results, Result{
						Ecosystem:  tool.Ecosystem,
						Reference:  tool.Reference,
						LockedHash: tool.Hash,
						LiveHash:   got.Resolution.Hash,
						Detail: fmt.Sprintf(
							"ALERT: %s resolved to different digest. "+
								"Locked: %s, Live: %s. Possible tag hijack.",
							tool.Reference,
							tool.Hash[:min(len(tool.Hash), 16)],
							got.Resolution.Hash[:min(len(got.Resolution.Hash), 16)],
						),
					})
				}
			}
		}
	}

	return results, warnings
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
