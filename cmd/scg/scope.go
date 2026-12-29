package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"github.com/data-insights-ai/rho-scg/internal/baseline"
	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/internal/scope"
	"github.com/data-insights-ai/rho-scg/policy"
)

// doScope audits a step's secret access against its tool's security profile.
// Fetches the profile from the platform, scans local env, matches forbidden patterns.
// If sanitize is true, actually removes forbidden secrets from the environment.
func doScope(ctx context.Context, logger *slog.Logger, workflowDir, jobName, stepName string, sanitize bool) error {
	_, err := doScopeDetailed(ctx, logger, workflowDir, jobName, stepName, sanitize)
	return err
}

// scopeOutcome is what doScopeDetailed found, for --json.
type scopeOutcome struct {
	Tool       string
	Source     string
	Violations []scope.Match
}

func doScopeDetailed(ctx context.Context, logger *slog.Logger, workflowDir, jobName, stepName string, sanitize bool) (scopeOutcome, error) {
	var out scopeOutcome
	// 1. Discover and parse workflows to find the step and its tool.
	workflows, err := project.ReadWorkflows(workflowDir)
	if err != nil {
		return out, err
	}

	stepTool, err := scope.FindStep(workflows, jobName, stepName)
	if err != nil {
		return out, err
	}

	// 2. Fetch security profile from the platform.
	root := project.Root("", workflowDir)
	rules, err := policy.Find(root)
	if err != nil {
		return out, fault.Operationalf("read policy: %w", err)
	}
	client := newClient()
	registries := private.New(rules, root)
	// What was private when it was recorded stays so.
	lockfile := config.Load().LockfilePath
	if _, statErr := os.Stat(lockfile); !errors.Is(statErr, fs.ErrNotExist) {
		lf, err := baseline.Read(lockfile)
		switch {
		case err == nil:
			registries.Remember(lf)
		case len(rules.Private) > 0 || baseline.HasPrivate(lockfile):
			return out, err
		}
	}
	client.Private = registries.Has

	baseRef := scope.BaseRef(stepTool.Reference)
	profile, err := client.FetchProfile(ctx, stepTool.Ecosystem, baseRef)
	if err != nil {
		return out, fault.Operationalf("fetch profile for %s: %w", baseRef, err)
	}

	// 3. Scan environment for secrets.
	envSecrets := scope.ScanEnv()

	// 4. Match secrets against forbidden patterns.
	violations, err := scope.Forbidden(profile, envSecrets)
	if err != nil {
		return out, fault.Operationalf("profile for %s: %w", stepTool.Reference, err)
	}

	// 5. --sanitize clears the variables in this process and nowhere else.
	//
	// os.Unsetenv changes the environment of the running scg process. The
	// command that runs after scg is a separate process that inherited its
	// environment from the shell or the workflow runner, so it still sees
	// the variable. Calling this "removed" taught people to rely on an
	// isolation property this path does not have; the flag stays for
	// compatibility, says what it does, and the exit status is what
	// actually gates the next step.
	if sanitize && len(violations) > 0 {
		for _, v := range violations {
			if err := os.Unsetenv(v.Secret); err != nil {
				return out, fault.Operationalf("could not unset %s: %w", v.Secret, err)
			}
			logger.Info("cleared forbidden secret in this process", "secret", v.Secret, "reason", v.Reason)
		}
	}

	// 6. Print results.
	report.Scope(os.Stdout, stepName, stepTool, profile, violations, sanitize)

	out = scopeOutcome{Tool: stepTool.Reference, Source: profile.Source, Violations: violations}
	if len(violations) > 0 {
		return out, fmt.Errorf("%d secret violation(s) found", len(violations))
	}

	return out, nil
}
