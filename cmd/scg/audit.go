package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/audit"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// doAudit runs both parts of the audit: drift and exposed secrets.
func doAudit(ctx context.Context, logger *slog.Logger, workflowDir, lockfilePath string, resolvers map[api.Ecosystem]resolver.Resolver) error {
	_, err := doAuditDetailed(ctx, logger, workflowDir, lockfilePath, resolvers)
	return err
}

func doAuditDetailed(ctx context.Context, logger *slog.Logger, workflowDir, lockfilePath string, resolvers map[api.Ecosystem]resolver.Resolver) (audit.Outcome, error) {
	root := project.Root("", workflowDir)
	workflows, err := project.Read(root, workflowDir)
	if err != nil {
		return audit.Outcome{}, fault.Operationalf("read project: %w", err)
	}
	rules, err := policy.Find(root)
	if err != nil {
		return audit.Outcome{}, fault.Operationalf("read policy: %w", err)
	}
	registries := private.New(rules, root)
	// The signature is checked exactly as scg check does: an audit that trusted
	// an unverified record would report on a file an attacker could have written.
	var lf *manifest.Lockfile
	if _, statErr := os.Stat(lockfilePath); statErr == nil {
		if lf, err = openBaseline(lockfilePath); err != nil {
			return audit.Outcome{}, err
		}
	}
	if lf != nil {
		registries.Remember(lf)
	}
	if err := registries.Exclude(ctx, workflows); err != nil {
		return audit.Outcome{}, err
	}
	client := newClient()
	client.Private = registries.Has
	out, err := audit.Run(ctx, logger, workflows, lf, registries.Wrap(resolvers), client)
	out.Selection = registries.Changes(out.Selection)
	for _, w := range out.Unverified {
		report.Warning(os.Stdout, "%s", w)
	}
	if err != nil {
		return out, err
	}
	for _, wf := range workflows {
		for _, u := range wf.Unsupported {
			if wf.Type == "github_actions" && (u.Reason == private.NotRead || u.Reason == private.NoRegistry) {
				out.Skipped = append(out.Skipped, "secret scoping: "+u.Raw+" is declared private, so there is no profile for it")
			}
		}
	}
	if lf == nil {
		out.Skipped = append([]string{"dependency integrity: no baseline at " + lockfilePath}, out.Skipped...)
	}
	if !slices.ContainsFunc(workflows, func(wf *parser.WorkflowFile) bool { return wf.Type == "github_actions" }) {
		out.Skipped = append([]string{"secret scoping: no workflow files under " + workflowDir}, out.Skipped...)
	}

	if len(out.Selection) > 0 {
		report.Selection(os.Stdout, out.Selection)
	}
	report.NotCovered(os.Stdout, workflows)
	report.Notices(os.Stdout, out.Notices)
	issues := out.Issues()
	report.Audit(os.Stdout, workflows, out, issues)

	// A finding is reported before incompleteness: a confirmed drift or a
	// secret violation stays a finding even when other items were skipped.
	if issues > 0 {
		return out, fmt.Errorf("audit found %d issue(s)", issues)
	}
	if len(out.Skipped) > 0 {
		return out, fault.Operationalf("incomplete audit: %d check(s) could not be completed \u2014 this is not a clean result", len(out.Skipped))
	}
	return out, nil
}
