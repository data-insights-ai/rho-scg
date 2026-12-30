package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/baseline"
	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/internal/rules"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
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
	// Refused are what a policy blocks, Accepted what an exception lets pass.
	Refused, Accepted []drift.Notice
	// Entries are all entries of the lockfile, Verdicts what the policies say.
	Entries  []drift.Entry
	Policies rules.Set
	Verdicts map[lookup.Ref]rules.Verdict
	// Problems are what kept the check from being complete, as a record says it:
	// without the text of an error, which can quote a file or name local paths.
	Problems []string
	// LockfileSHA256 is empty if there was no lockfile to trust.
	LockfileSHA256 string
	Total          int
	Verified       int
	// Selection is what the project declares that the baseline does not
	// record, and the reverse. A baseline that no longer describes the
	// project is not a baseline, however well its own entries verify.
	Selection []selection.Change
	// NotCovered are declared dependencies nothing is checked for.
	NotCovered []parser.UnsupportedRef
	// Private reports whether a name or a declaration is about a private package.
	// It is nil if that is not known; then no name may leave this machine.
	Private func(ecosystem, declaration string) bool
	// HidesUncovered: what is not covered can contain a private name.
	HidesUncovered bool
}

// found: something is wrong with the dependencies, whatever else was not checked.
func (out checkOutcome) found() bool {
	return len(out.Results) > 0 || len(out.Selection) > 0 || len(out.Refused) > 0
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
	if out.LockfileSHA256, err = fileDigest(lockfilePath); err != nil {
		return out, fault.Operationalf("read lockfile: %w", err)
	}

	root := project.Root(projectRoot, workflowDir)
	policies, err := rules.Repository(root)
	if err != nil { // before anybody is asked: a package it declares private must not be named
		return out, fault.Operationalf("%w; nobody was asked about any package, because it can declare some private", err)
	}
	registries := private.New(policies.OfRepository(), root)
	registries.Remember(lf)
	out.Private, out.HidesUncovered = registries.Has, registries.HidesUncovered()

	// 2. Compare what the project declares now with what was reviewed.
	//
	// Drift iterates the baseline, so a dependency added after the baseline
	// was written never reaches it. This comparison is the one that notices.
	// A file that cannot be read is reported last: a drift found in the rest
	// is worth more, but without either the check is incomplete.
	declared, unread := project.Read(root, workflowDir)
	switch {
	case unread != nil:
		report.Warning(os.Stdout, "project files could not be read: %v", unread)
		out.Problems = append(out.Problems, "The files of the project could not be read, so they were not compared with the lockfile.")
	default:
		if len(declared) == 0 {
			report.Warning(os.Stdout, "no project files found from here; pass -root if the project lies elsewhere")
		}
		if err := registries.Exclude(ctx, declared); err != nil {
			out.Problems = append(out.Problems, "The files of the project were not compared with the lockfile: the time ran out.")
			return out, err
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
	out.Selection = registries.Changes(out.Selection)

	// 3. Detect drift (continues on per-tool errors).
	policies, unjudged := policies.WithOrganization(ctx, newClient())
	if unjudged != nil {
		report.Warning(os.Stdout, "%v", unjudged)
		out.Problems = append(out.Problems, rules.Problem(unjudged))
	}
	resolvers := registries.Wrap(buildResolvers())
	entries, notices := drift.Compare(ctx, lf, resolvers, logger)
	results, warnings := drift.Findings(entries)
	out.Entries, out.Policies = entries, policies
	if len(policies) > 0 {
		notices = out.applyPolicies(lf, resolvers)
	}
	out.Results, out.Warnings, out.Notices = results, warnings, notices

	// 4. Emit SARIF before reporting, so the findings reach GitHub code
	// scanning even on the paths below that return an error.
	if sarifPath != "" {
		unverified := warnings
		if unread != nil {
			unverified = append(slices.Clone(warnings), fmt.Sprintf("project files could not be read, so the check is incomplete: %v", unread))
		}
		if unjudged != nil {
			unverified = append(slices.Clone(unverified), fmt.Sprintf("not every policy was applied, so the check is incomplete: %v", unjudged))
		}
		if err := report.WriteSARIFFile(sarifPath, lockfilePath, results, out.Selection, out.Refused, unverified); err != nil {
			out.Problems = append(out.Problems, "The SARIF report could not be written.")
			return out, fault.Operationalf("write SARIF report: %w", err)
		}
	}

	// 5. Report. Findings come before what could not be checked: an incomplete
	// check must not hide them behind "retry".
	for _, w := range warnings {
		report.Warning(os.Stdout, "%s", w)
	}
	report.Notices(os.Stdout, notices)
	report.Accepted(os.Stdout, out.Accepted)
	out.Total = drift.Entries(lf)
	out.Verified = out.Total - len(warnings)

	if len(out.Selection) > 0 {
		report.Selection(os.Stderr, out.Selection)
	}
	if len(out.Refused) > 0 {
		report.Refused(os.Stderr, out.Refused)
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
	if len(out.Refused) > 0 {
		return out, fmt.Errorf("the policy refuses %d dependency version(s)", versions(out.Refused))
	}
	if len(warnings) > 0 {
		report.Failure(os.Stdout, "%d of %d tools verified, %d could not be checked.", out.Verified, out.Total, len(warnings))
		return out, fault.Operationalf("incomplete verification: %d of %d tools could not be checked", len(warnings), out.Total)
	}
	if unread != nil {
		return out, fault.Operationalf("incomplete verification: project files could not be read, so nobody knows whether they still match the baseline: %w", unread)
	}
	if unjudged != nil {
		return out, fault.Operationalf("incomplete verification: not every policy was applied: %w", unjudged)
	}
	report.Println(os.Stdout)
	report.Success(os.Stdout, "All %d tool entries verified, no drift detected.", out.Total)
	report.Println(os.Stdout)
	return out, nil
}

// applyPolicies judges every recorded version the platform answered for. What a
// person should look at stays a notice, as it does without a policy; that a
// history is not known yet says nothing worth one.
func (out *checkOutcome) applyPolicies(lf *manifest.Lockfile, resolvers map[api.Ecosystem]resolver.Resolver) (notices []drift.Notice) {
	out.Verdicts = map[lookup.Ref]rules.Verdict{}
	now := time.Now()
	for _, pipeline := range lf.Pipelines {
		for _, step := range pipeline.Steps {
			for _, tool := range step.Tools {
				id := lookup.Ref{Ecosystem: tool.Ecosystem, Reference: tool.Reference}
				_, seen := out.Verdicts[id]
				r, ok := resolvers[api.Ecosystem(tool.Ecosystem)].(interface {
					Answered(reference string) *resolver.Resolution
				})
				if !ok || seen {
					continue
				}
				answer := r.Answered(tool.Reference)
				if answer == nil {
					continue
				}
				verdict := out.Policies.Judge(policy.Facts{Ecosystem: tool.Ecosystem, Reference: tool.Reference, PublishedAt: answer.PublishedAt, Notices: answer.Notices}, now)
				out.Verdicts[id] = verdict
				for _, reason := range verdict.Reasons {
					n := drift.Notice{Ecosystem: tool.Ecosystem, Reference: tool.Reference, Notice: api.Notice{Kind: reason.Rule, Detail: reason.Detail},
						Source: reason.Source, Accepted: reason.Accepted, AcceptedBy: reason.AcceptedBy}
					switch {
					case reason.Action == policy.Block:
						out.Refused = append(out.Refused, n)
					case reason.Accepted != "":
						out.Accepted = append(out.Accepted, n)
					case reason.Action == policy.Ask && reason.Rule != policy.RuleUnknownHistory:
						notices = append(notices, n)
					}
				}
			}
		}
	}
	return notices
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
	client := platform.NewClient(cfg.PlatformBaseURL, cfg.PlatformAPIKey)
	if cfg.PlatformAPIKey == "" && cfg.Organization != "" {
		workflow := platform.GitHubWorkflow(cfg.Organization)
		if workflow == nil {
			warnNoWorkflow()
		}
		client.ActFor(workflow)
	}
	return client
}

var warnNoWorkflow = sync.OnceFunc(func() {
	_, _ = fmt.Fprintln(os.Stderr, "SCG_ORGANIZATION is set, but GitHub gives this job no token, so scg asks without an account. The job needs the permission id-token: write; pull requests from forks never get one.")
})

// buildResolvers creates platform resolvers for all supported ecosystems.
// The platform IS the resolver. No GitHub token needed.
func buildResolvers() map[api.Ecosystem]resolver.Resolver {
	client := newClient()

	return map[api.Ecosystem]resolver.Resolver{
		api.EcoGitHubAction: platform.NewResolver(client, api.EcoGitHubAction),
		api.EcoDocker:       platform.NewResolver(client, api.EcoDocker),
		api.EcoPyPI:         platform.NewResolver(client, api.EcoPyPI),
		api.EcoNPM:          platform.NewResolver(client, api.EcoNPM),
		api.EcoGo:           platform.NewResolver(client, api.EcoGo),
	}
}
