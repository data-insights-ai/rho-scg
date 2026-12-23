package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/platform"
	"github.com/data-insights-ai/rho-scg/resolver"
	"github.com/data-insights-ai/rho-scg/scoper"
)

// auditViolation is a forbidden secret and the step whose tool would see it.
type auditViolation struct {
	StepName string
	secretMatch
}

// doAudit runs both parts of the audit: drift and exposed secrets.
func doAudit(ctx context.Context, logger *slog.Logger, workflowDir, lockfilePath string, resolvers map[resolver.Ecosystem]resolver.Resolver) error {
	_, err := doAuditDetailed(ctx, logger, workflowDir, lockfilePath, resolvers)
	return err
}

// auditOutcome is what doAuditDetailed found, for --json.
type auditOutcome struct {
	Drift      []manifest.DriftResult
	Unverified []string
	Violations []auditViolation
	// Skipped names what the audit could not check and why. Completeness is
	// tracked apart from findings: "nothing found" and "nothing checked"
	// are different answers and must never print the same.
	Skipped []string
	// Selection and NotCovered are as in a check.
	Selection  []selectionChange
	NotCovered []parser.UnsupportedRef
	// LockedEntries is how many entries of the baseline were compared.
	LockedEntries int
}

func doAuditDetailed(ctx context.Context, logger *slog.Logger, workflowDir, lockfilePath string, resolvers map[resolver.Ecosystem]resolver.Resolver) (auditOutcome, error) {
	workflows, err := readProject(resolveProjectRoot("", workflowDir), workflowDir)
	if err != nil {
		return auditOutcome{}, operational("read project: %w", err)
	}
	// The signature is checked exactly as scg check does: an audit that trusted
	// an unverified record would report on a file an attacker could have written.
	var lf *manifest.Lockfile
	if _, statErr := os.Stat(lockfilePath); statErr == nil {
		if lf, err = openBaseline(lockfilePath); err != nil {
			return auditOutcome{}, err
		}
	}
	cfg := config.Load()
	out, err := audit(ctx, logger, workflows, lf, resolvers, platform.NewClient(cfg.PlatformBaseURL, cfg.PlatformAPIKey))
	for _, w := range out.Unverified {
		printWarning(os.Stdout, "%s", w)
	}
	if err != nil {
		return out, err
	}
	if lf == nil {
		out.Skipped = append([]string{"dependency integrity: no baseline at " + lockfilePath}, out.Skipped...)
	}
	if !slices.ContainsFunc(workflows, func(wf *parser.WorkflowFile) bool { return wf.Type == "github_actions" }) {
		out.Skipped = append([]string{"secret scoping: no workflow files under " + workflowDir}, out.Skipped...)
	}

	if len(out.Selection) > 0 {
		printSelectionChanges(os.Stdout, out.Selection)
	}
	printNotCovered(os.Stdout, workflows)
	issues := len(out.Drift) + len(out.Violations) + len(out.Selection)
	printAuditReport(os.Stdout, workflows, out, issues)

	// A finding is reported before incompleteness: a confirmed drift or a
	// secret violation stays a finding even when other items were skipped.
	if issues > 0 {
		return out, fmt.Errorf("audit found %d issue(s)", issues)
	}
	if len(out.Skipped) > 0 {
		return out, operational("incomplete audit: %d check(s) could not be completed \u2014 this is not a clean result", len(out.Skipped))
	}
	return out, nil
}

// audit compares a project with its baseline, if it has one, and the secrets of
// this environment with the profiles of the tools its workflows run.
func audit(
	ctx context.Context, logger *slog.Logger, workflows []*parser.WorkflowFile, lf *manifest.Lockfile,
	resolvers map[resolver.Ecosystem]resolver.Resolver, client *platform.Client,
) (auditOutcome, error) {
	var out auditOutcome
	if lf != nil {
		out.LockedEntries = countLockedTools(lf)
		out.Selection = compareSelection(workflows, lf)
		out.Drift, out.Unverified = detectDriftWithPartialFailure(ctx, lf, resolvers, logger)
		for _, w := range out.Unverified {
			out.Skipped = append(out.Skipped, "dependency integrity: "+w)
		}
	}
	for _, wf := range workflows {
		out.NotCovered = append(out.NotCovered, wf.Unsupported...)
	}

	envSecrets := scoper.ScanEnv()
	type use struct{ path, job, step, ref string } // steps of two jobs may share a name
	seen := make(map[use]bool)
	missing := make(map[string]bool)
	for _, wf := range workflows {
		if wf.Type != "github_actions" {
			continue // packages and images get no secrets of their own
		}
		for _, tool := range wf.Tools {
			baseRef := extractBaseRef(tool.Reference)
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
			found, err := forbiddenSecrets(profile, envSecrets)
			if err != nil {
				return out, operational("profile for %s: %w", baseRef, err)
			}
			for _, f := range found {
				out.Violations = append(out.Violations, auditViolation{StepName: tool.StepName, secretMatch: f})
			}
		}
	}
	return out, nil
}

// countLockedTools counts the entries a baseline actually carries, so the
// report can say how much was compared rather than implying everything was.
func countLockedTools(lf *manifest.Lockfile) int {
	n := 0
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			n += len(s.Tools)
		}
	}
	return n
}

func printAuditReport(
	w *os.File,
	workflows []*parser.WorkflowFile,
	out auditOutcome,
	issues int,
) {
	outf(w, "\n  %s\n\n", bold("SCG Audit Report"))

	totalSteps := 0
	for _, wf := range workflows {
		totalSteps += len(wf.Steps)
	}
	outf(w, "  Pipelines: %d\n", len(workflows))
	outf(w, "  Steps:     %d\n", totalSteps)
	outf(w, "  Tools:     %d\n\n", len(collectUniqueTools(workflows)))

	outf(w, "  %s\n", bold("Dependency Integrity"))
	switch {
	case out.LockedEntries == 0:
		printWarning(w, "No signed baseline was compared.")
	case len(out.Drift) == 0:
		printSuccess(w, "No drift detected in %d baseline entries.", out.LockedEntries)
	default:
		for _, d := range out.Drift {
			printFailure(w, "CRITICAL: %s", d.Reference)
			outf(w, "      Locked: %s\n", dim(d.LockedHash))
			outf(w, "      Live:   %s\n", dim(d.LiveHash))
		}
	}
	outln(w)

	outf(w, "  %s\n", bold("Secret Exposure"))
	if len(out.Violations) == 0 {
		printSuccess(w, "No secret violations found.")
	} else {
		for _, v := range out.Violations {
			printFailure(w, "Step %q: %s — %s", v.StepName, v.Secret, v.Reason)
		}
	}
	outln(w)

	if len(out.Skipped) > 0 {
		outf(w, "  %s\n", bold("Not checked"))
		for _, s := range out.Skipped {
			printWarning(w, "%s", s)
		}
		outln(w)
	}

	switch {
	case issues > 0:
		outf(w, "  Result: %s (%d issue(s))\n\n", red(bold("FAIL")), issues)
	case len(out.Skipped) > 0:
		// Never PASS on an audit that did not complete: a clean report the
		// reader cannot distinguish from an unchecked one is the failure
		// mode this command exists to avoid.
		outf(w, "  Result: %s (%d check(s) not completed)\n\n", bold("INCOMPLETE"), len(out.Skipped))
	default:
		outf(w, "  Result: %s (%d baseline entries compared)\n\n", green(bold("PASS")), out.LockedEntries)
	}
}
