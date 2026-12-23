package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/baseline"
	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// doCheck validates a lockfile against live resolution.
// Signatures are always verified. No bypass.
// checkOutcome is what a check found, for --json and callers that report
// it themselves; doCheck prints it and returns only the verdict.
type checkOutcome struct {
	Results  []drift.Result
	Warnings []string
	Notices  []drift.Notice
	Total    int
	Verified int
	// Selection is what the project declares that the baseline does not
	// record, and the reverse. A baseline that no longer describes the
	// project is not a baseline, however well its own entries verify.
	Selection []selection.Change
	// NotCovered are declared dependencies nothing is checked for.
	NotCovered []parser.UnsupportedRef
}

func doCheck(ctx context.Context, logger *slog.Logger, projectRoot, workflowDir, lockfilePath, sarifPath string) error {
	_, err := doCheckDetailed(ctx, logger, projectRoot, workflowDir, lockfilePath, sarifPath)
	return err
}

func doCheckDetailed(ctx context.Context, logger *slog.Logger, projectRoot, workflowDir, lockfilePath, sarifPath string) (checkOutcome, error) {
	var out checkOutcome
	// 1. Read the lockfile and verify its signature (mandatory, no bypass).
	lf, err := openBaseline(lockfilePath)
	if err != nil {
		return out, err
	}

	// 2. Compare what the project declares now with what was reviewed.
	//
	// Drift iterates the baseline, so a dependency added after the baseline
	// was written never reaches it. This comparison is the one that notices.
	// A file that cannot be read is reported last: a drift found in the rest
	// is worth more, but without either the check is incomplete.
	declared, unread := project.Read(project.Root(projectRoot, workflowDir), workflowDir)
	switch {
	case unread != nil:
		report.Warning(os.Stdout, "project files could not be read: %v", unread)
	default:
		if len(declared) == 0 {
			report.Warning(os.Stdout, "no project files found from here; pass -root if the project lies elsewhere")
		}
		out.Selection = selection.Compare(declared, lf)
		for _, wf := range declared {
			out.NotCovered = append(out.NotCovered, wf.Unsupported...)
		}
		report.NotCovered(os.Stdout, declared)
		if lf.Version < 2 {
			report.Warning(os.Stdout, "%s was written by an older scg and does not say what it leaves out; run 'scg update'", lockfilePath)
		}
	}

	// 3. Detect drift (continues on per-tool errors).
	results, warnings, notices := drift.Detect(ctx, lf, buildResolvers(), logger)
	out.Results, out.Warnings, out.Notices = results, warnings, notices

	// 4. Emit SARIF before reporting, so the findings reach GitHub code
	// scanning even on the paths below that return an error.
	if sarifPath != "" {
		unverified := warnings
		if unread != nil {
			unverified = append(slices.Clone(warnings), fmt.Sprintf("project files could not be read, so the check is incomplete: %v", unread))
		}
		if err := report.WriteSARIFFile(sarifPath, lockfilePath, results, out.Selection, unverified); err != nil {
			return out, fault.Operationalf("write SARIF report: %w", err)
		}
	}

	// 5. Report. Findings come before what could not be checked: an incomplete
	// check must not hide them behind "retry".
	for _, w := range warnings {
		report.Warning(os.Stdout, "%s", w)
	}
	report.Notices(os.Stdout, notices)
	out.Total = drift.Entries(lf)
	out.Verified = out.Total - len(warnings)

	if len(out.Selection) > 0 {
		report.Selection(os.Stderr, out.Selection)
	}
	if len(results) > 0 {
		report.Printf(os.Stderr, "\n  %s\n\n", report.Red(report.Bold("CRITICAL DRIFT DETECTED")))
		for _, d := range results {
			report.Failure(os.Stderr, "%s", d.Reference)
			report.Printf(os.Stderr, "      Locked: %s\n", report.Dim(d.LockedHash))
			report.Printf(os.Stderr, "      Live:   %s\n", report.Dim(d.LiveHash))
			report.Printf(os.Stderr, "      %s\n\n", d.Detail)
		}
		report.Printf(os.Stderr, "  %s\n\n", report.Red("Build HALTED. Exit code: 1"))
		return out, fmt.Errorf("drift detected: %d tool(s) changed", len(results))
	}
	if len(out.Selection) > 0 {
		return out, fmt.Errorf("%d dependency change(s) outside the reviewed baseline", len(out.Selection))
	}
	if len(warnings) > 0 {
		report.Failure(os.Stdout, "%d of %d tools verified, %d could not be checked.", out.Verified, out.Total, len(warnings))
		return out, fault.Operationalf("incomplete verification: %d of %d tools could not be checked", len(warnings), out.Total)
	}
	if unread != nil {
		return out, fault.Operationalf("incomplete verification: project files could not be read, so nobody knows whether they still match the baseline: %w", unread)
	}
	report.Println(os.Stdout)
	report.Success(os.Stdout, "All %d tool entries verified, no drift detected.", out.Total)
	report.Println(os.Stdout)
	return out, nil
}

// openBaseline reads the signed lockfile and says so.
func openBaseline(path string) (*manifest.Lockfile, error) {
	lf, err := baseline.Read(path)
	if err == nil {
		report.Success(os.Stdout, "Signature verified (SCG platform key %s)", manifest.PlatformKeyFingerprint())
	}
	return lf, err
}

// newClient returns the platform client for this configuration.
func newClient() *platform.Client {
	cfg := config.Load()
	return platform.NewClient(cfg.PlatformBaseURL, cfg.PlatformAPIKey)
}

// buildResolvers creates platform resolvers for all supported ecosystems.
// The platform IS the resolver. No GitHub token needed.
func buildResolvers() map[api.Ecosystem]resolver.Resolver {
	client := newClient()

	return map[api.Ecosystem]resolver.Resolver{
		api.EcoGitHubAction: platform.NewResolver(client, api.EcoGitHubAction),
		api.EcoDocker:       platform.NewResolver(client, api.EcoDocker),
		api.EcoPyPI:         platform.NewResolver(client, api.EcoPyPI),
		api.EcoNPM:          platform.NewResolver(client, api.EcoNPM),
	}
}
