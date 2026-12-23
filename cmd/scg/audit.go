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

type auditViolation struct {
	StepName string
	Secret   string
	Pattern  string
	Reason   string
}

// doAudit runs a full security audit: drift detection + secret exposure analysis.
// Both layers go through the platform — no local graph.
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
}

func doAuditDetailed(ctx context.Context, logger *slog.Logger, workflowDir, lockfilePath string, resolvers map[resolver.Ecosystem]resolver.Resolver) (auditOutcome, error) {
	var out auditOutcome
	workflows, err := readProject(resolveProjectRoot("", workflowDir), workflowDir)
	if err != nil {
		return out, operational("read project: %w", err)
	}
	if !slices.ContainsFunc(workflows, func(wf *parser.WorkflowFile) bool { return wf.Type == "github_actions" }) {
		out.Skipped = append(out.Skipped, "secret scoping: no workflow files under "+workflowDir)
	}

	// Layer 1: drift against the recorded baseline. The signature is checked
	// against the pinned platform key exactly as scg check does; an audit
	// that trusted an unverified record would report on a file an attacker
	// could have written.
	var driftResults []manifest.DriftResult
	var lockedEntries int
	if _, statErr := os.Stat(lockfilePath); statErr == nil {
		lf, err := readSignedLockfile(lockfilePath)
		if err != nil {
			return out, err
		}
		lockedEntries = countLockedTools(lf)
		out.Selection = compareSelection(workflows, lf)

		var driftWarnings []string
		driftResults, driftWarnings, err = detectDriftWithPartialFailure(ctx, lf, resolvers, logger)
		if err != nil {
			return out, fmt.Errorf("drift detection: %w", err)
		}
		for _, w := range driftWarnings {
			printWarning(os.Stdout, "%s", w)
		}
		out.Unverified = driftWarnings
		for _, w := range driftWarnings {
			out.Skipped = append(out.Skipped, "dependency integrity: "+w)
		}
	} else {
		out.Skipped = append(out.Skipped, "dependency integrity: no baseline at "+lockfilePath)
	}

	// Layer 2: Secret scoping via platform profiles.
	cfg := config.Load()
	client := platform.NewClient(cfg.PlatformBaseURL, cfg.PlatformAPIKey)
	envSecrets := scoper.ScanEnv()

	var violations []auditViolation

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
				// compared. Saying so is the difference between "clean" and
				// "not looked at".
				logger.Info("no profile for tool", "ref", baseRef, "err", err)
				missing[this.ref] = true
				reason := "secret scoping: no profile for " + baseRef
				if !errors.Is(err, platform.ErrNotFound) {
					reason = fmt.Sprintf("secret scoping: profile for %s not read: %v", baseRef, err)
				}
				out.Skipped = append(out.Skipped, reason)
				continue
			}

			compiled, err := compileForbidden(profile.ForbiddenSecrets)
			if err != nil {
				return out, operational("profile for %s: %w", baseRef, err)
			}

			for _, secret := range envSecrets {
				for i, re := range compiled {
					if re.MatchString(secret) {
						violations = append(violations, auditViolation{
							StepName: tool.StepName,
							Secret:   secret,
							Pattern:  profile.ForbiddenSecrets[i].Pattern,
							Reason:   profile.ForbiddenSecrets[i].Reason,
						})
						break
					}
				}
			}
		}
	}

	out.Drift = driftResults
	out.Violations = violations

	// Print report.
	if len(out.Selection) > 0 {
		printSelectionChanges(os.Stdout, out.Selection)
	}
	for _, wf := range workflows {
		out.NotCovered = append(out.NotCovered, wf.Unsupported...)
	}
	printNotCovered(os.Stdout, workflows)
	issues := len(driftResults) + len(violations) + len(out.Selection)
	printAuditReport(os.Stdout, workflows, driftResults, violations, out.Skipped, lockedEntries, issues)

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
	driftResults []manifest.DriftResult,
	violations []auditViolation,
	skipped []string,
	lockedEntries, issues int,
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
	case lockedEntries == 0:
		printWarning(w, "No signed baseline was compared.")
	case len(driftResults) == 0:
		printSuccess(w, "No drift detected in %d baseline entries.", lockedEntries)
	default:
		for _, d := range driftResults {
			printFailure(w, "CRITICAL: %s", d.Reference)
			outf(w, "      Locked: %s\n", dim(d.LockedHash))
			outf(w, "      Live:   %s\n", dim(d.LiveHash))
		}
	}
	outln(w)

	outf(w, "  %s\n", bold("Secret Exposure"))
	if len(violations) == 0 {
		printSuccess(w, "No secret violations found.")
	} else {
		for _, v := range violations {
			printFailure(w, "Step %q: %s — %s", v.StepName, v.Secret, v.Reason)
		}
	}
	outln(w)

	if len(skipped) > 0 {
		outf(w, "  %s\n", bold("Not checked"))
		for _, s := range skipped {
			printWarning(w, "%s", s)
		}
		outln(w)
	}

	switch {
	case issues > 0:
		outf(w, "  Result: %s (%d issue(s))\n\n", red(bold("FAIL")), issues)
	case len(skipped) > 0:
		// Never PASS on an audit that did not complete: a clean report the
		// reader cannot distinguish from an unchecked one is the failure
		// mode this command exists to avoid.
		outf(w, "  Result: %s (%d check(s) not completed)\n\n", bold("INCOMPLETE"), len(skipped))
	default:
		outf(w, "  Result: %s (%d baseline entries compared)\n\n", green(bold("PASS")), lockedEntries)
	}
}
