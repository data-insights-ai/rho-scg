// Package audit compares a project with its baseline and the secrets of the
// environment with the profiles of the tools it runs.
package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/scope"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Violation is a forbidden secret and the step whose tool would see it.
type Violation struct {
	StepName string
	scope.Match
}

// Outcome is what doAuditDetailed found, for --json.
type Outcome struct {
	Drift      []drift.Result
	Unverified []string
	Notices    []drift.Notice
	Violations []Violation
	// Skipped names what the audit could not check and why. Completeness is
	// tracked apart from findings: "nothing found" and "nothing checked"
	// are different answers and must never print the same.
	Skipped []string
	// Selection and NotCovered are as in a check.
	Selection  []selection.Change
	NotCovered []parser.UnsupportedRef
	// LockedEntries is how many entries of the baseline were compared.
	LockedEntries int
}

// Issues is how many findings there are.
func (o Outcome) Issues() int { return len(o.Drift) + len(o.Violations) + len(o.Selection) }

// audit compares a project with its baseline, if it has one, and the secrets of
// this environment with the profiles of the tools its workflows run.
func Run(
	ctx context.Context, logger *slog.Logger, workflows []*parser.WorkflowFile, lf *manifest.Lockfile,
	resolvers map[api.Ecosystem]resolver.Resolver, client *platform.Client,
) (Outcome, error) {
	var out Outcome
	if lf != nil {
		out.LockedEntries = drift.Entries(lf)
		out.Selection = selection.Compare(workflows, lf)
		out.Drift, out.Unverified, out.Notices = drift.Detect(ctx, lf, resolvers, logger)
		for _, w := range out.Unverified {
			out.Skipped = append(out.Skipped, "dependency integrity: "+w)
		}
	}
	for _, wf := range workflows {
		out.NotCovered = append(out.NotCovered, wf.Unsupported...)
	}

	envSecrets := scope.ScanEnv()
	type use struct{ path, job, step, ref string } // steps of two jobs may share a name
	seen := make(map[use]bool)
	missing := make(map[string]bool)
	for _, wf := range workflows {
		if wf.Type != "github_actions" {
			continue // packages and images get no secrets of their own
		}
		for _, tool := range wf.Tools {
			baseRef := scope.BaseRef(tool.Reference)
			this := use{wf.Path, tool.JobName, tool.StepName, tool.Ecosystem + ":" + baseRef}
			if seen[this] || missing[this.ref] {
				continue
			}
			seen[this] = true

			profile, err := client.FetchProfile(ctx, tool.Ecosystem, baseRef)
			if err != nil {
				// A tool without a profile is a tool whose secrets nobody
				// compared: "not looked at", not "clean".
				logger.Info("no profile for tool", "ref", baseRef, "err", err)
				missing[this.ref] = true
				reason := "secret scoping: no profile for " + baseRef
				if !errors.Is(err, platform.ErrNotFound) {
					reason = fmt.Sprintf("secret scoping: profile for %s not read: %v", baseRef, err)
				}
				out.Skipped = append(out.Skipped, reason)
				continue
			}
			found, err := scope.Forbidden(profile, envSecrets)
			if err != nil {
				return out, fault.Operationalf("profile for %s: %w", baseRef, err)
			}
			for _, f := range found {
				out.Violations = append(out.Violations, Violation{StepName: tool.StepName, Match: f})
			}
		}
	}
	return out, nil
}
