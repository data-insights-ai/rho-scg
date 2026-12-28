package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/baseline"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// doInit records what the project declares in a signed lockfile.
func doInit(ctx context.Context, logger *slog.Logger, projectRoot, workflowDir, lockfilePath string, resolvers map[api.Ecosystem]resolver.Resolver, signer baseline.Signer) error {
	root := project.Root(projectRoot, workflowDir)

	workflows, err := project.Read(root, workflowDir)
	if err != nil {
		return err
	}
	rules, err := policy.Find(root)
	if err != nil {
		return fault.Operationalf("read policy: %w", err)
	}
	b, err := baseline.Create(ctx, logger, root, lockfilePath, workflows, private.New(rules, root), resolvers, signer)
	if err != nil {
		return err
	}
	if err := b.Write(lockfilePath); err != nil {
		return err
	}

	report.Recorded(os.Stdout, workflows, b.Resolved, lockfilePath)
	if b.Private() {
		report.Printf(os.Stdout, "  Private packages are recorded in %s; their names were not sent to the platform. Commit both files.\n\n", baseline.PrivateFile(lockfilePath))
	}
	return nil
}
