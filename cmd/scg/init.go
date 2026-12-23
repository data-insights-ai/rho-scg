package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/baseline"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// doInit records what the project declares in a signed lockfile.
func doInit(ctx context.Context, logger *slog.Logger, projectRoot, workflowDir, lockfilePath string, resolvers map[api.Ecosystem]resolver.Resolver, signer baseline.Signer) error {
	root := project.Root(projectRoot, workflowDir)

	workflows, err := project.Read(root, workflowDir)
	if err != nil {
		return err
	}
	lf, resolved, err := baseline.Create(ctx, logger, root, workflows, resolvers, signer)
	if err != nil {
		return err
	}
	if err := manifest.WriteLockfile(lockfilePath, lf); err != nil {
		return err
	}

	report.Recorded(os.Stdout, workflows, resolved, lockfilePath)
	return nil
}
