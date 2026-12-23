// Package baseline creates and reads the signed lockfile a project is compared
// with.
package baseline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/repo"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Create resolves what the project declares and has the platform sign
// the result.
func Create(
	ctx context.Context, logger *slog.Logger, root string, workflows []*parser.WorkflowFile, resolvers map[api.Ecosystem]resolver.Resolver, signer Signer,
) (*manifest.Lockfile, map[lookup.Ref]*resolver.Resolution, error) {
	uniqueTools := Tools(workflows)
	logger.Info("found dependencies", "tools", len(uniqueTools))

	// An empty lockfile looks protective and protects nothing, so a project
	// with no supported input is told so instead of being handed one.
	if len(uniqueTools) == 0 {
		return nil, nil, fmt.Errorf("no supported dependencies found in %q\n"+
			"scg reads .github/workflows/*.yml, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, "+
			"poetry.lock, uv.lock, Pipfile.lock, requirements*.txt, Dockerfile and Containerfile. "+
			"Run from your project root, or pass "+
			"-root; an empty lockfile would claim a protection it does not give", root)
	}

	elsewhere := map[lookup.Ref]bool{}
	for _, wf := range workflows {
		for _, t := range wf.Tools {
			if t.Address != "" {
				elsewhere[lookup.Ref{Ecosystem: t.Ecosystem, Reference: t.Reference}] = true
			}
		}
	}
	resolved, private, err := resolveTools(ctx, logger, uniqueTools, elsewhere, resolvers)
	if err != nil {
		return nil, nil, err
	}
	selection.MoveUnprovable(workflows, func(tool parser.ToolRef, _ string) (string, bool) {
		u := lookup.Ref{Ecosystem: tool.Ecosystem, Reference: tool.Reference}
		if private[u] {
			return "", true
		}
		return resolved[u].Hash, false
	})

	for _, wf := range workflows {
		for _, t := range wf.Tools {
			if res := resolved[lookup.Ref{Ecosystem: t.Ecosystem, Reference: t.Reference}]; res != nil && selection.OtherArtifact(t.Integrity, res.Hash) {
				return nil, nil, fmt.Errorf("%s demands another file for %s than the one npm published (%s instead of %s); no baseline is recorded from it", wf.Path, t.Reference, t.Integrity, res.Hash)
			}
		}
	}

	lf := buildLockfile(workflows, resolved)

	// The platform keys watches by the repository, where it can be told.
	if name, err := repo.Detect(root, ""); err == nil {
		for i := range lf.Pipelines {
			lf.Pipelines[i].Repo = name
		}
	}

	// There is deliberately no fallback to a local key: a lockfile nobody can
	// verify is worse than an unsigned one, because it claims a property it
	// does not have. If signing fails, init fails.
	if err := signer.SignLockfile(ctx, lf); err != nil {
		return nil, nil, fault.Operationalf("cannot sign lockfile: %w\n"+
			"scg init will not write an unsigned lockfile. Check connectivity to "+
			"the SCG platform, or set SCG_API_KEY if you are rate limited", err)
	}
	return lf, resolved, nil
}

// Tools lists each dependency once. Ecosystem and reference together
// are its identity: two registries can hold the same name and version.
func Tools(workflows []*parser.WorkflowFile) []lookup.Ref {
	seen := map[lookup.Ref]bool{}
	var tools []lookup.Ref
	for _, wf := range workflows {
		for _, t := range wf.Tools {
			if u := (lookup.Ref{Ecosystem: t.Ecosystem, Reference: t.Reference}); !seen[u] {
				seen[u] = true
				tools = append(tools, u)
			}
		}
	}
	slices.SortFunc(tools, lookup.Compare)
	return tools
}

// resolveTools resolves every dependency via the platform, or says of all of
// them that failed why. A digest the platform has not confirmed lately is no
// baseline: check would refuse to compare with it. One from elsewhere that the
// platform does not know is private, which is no failure.
func resolveTools(
	ctx context.Context, logger *slog.Logger, tools []lookup.Ref, elsewhere map[lookup.Ref]bool, resolvers map[api.Ecosystem]resolver.Resolver,
) (resolved map[lookup.Ref]*resolver.Resolution, private map[lookup.Ref]bool, err error) {
	resolved, private = make(map[lookup.Ref]*resolver.Resolution, len(tools)), map[lookup.Ref]bool{}
	results := lookup.Resolve(ctx, tools, resolvers, logger)
	var errs []error
	for _, u := range tools {
		switch got := results[u]; {
		case elsewhere[u] && errors.Is(got.Err, platform.ErrNotFound):
			private[u] = true
		case got.Err != nil:
			errs = append(errs, fmt.Errorf("resolve %s: %w", u.Reference, got.Err))
		case got.Stale:
			errs = append(errs, fault.Operationalf("resolve %s: the platform last confirmed it %s ago and could not do so now", u.Reference, got.StaleAge.Round(time.Minute)))
		default:
			resolved[u] = got.Resolution
		}
	}
	return resolved, private, errors.Join(errs...)
}

// buildLockfile constructs a Lockfile from parsed workflows and resolved digests.
func buildLockfile(workflows []*parser.WorkflowFile, resolved map[lookup.Ref]*resolver.Resolution) *manifest.Lockfile {
	lf := &manifest.Lockfile{
		Version:     manifest.CurrentVersion,
		GeneratedAt: time.Now().UTC(),
	}

	for _, wf := range workflows {
		pe := manifest.PipelineEntry{
			Path: wf.Path,
			Type: wf.Type,
		}

		stepKey := func(job, step string) string { return job + ":" + step }

		secretsByStep := make(map[string][]manifest.SecretEntry)
		for _, s := range wf.Secrets {
			key := stepKey(s.JobName, s.StepName)
			secretsByStep[key] = append(secretsByStep[key], manifest.SecretEntry{
				Name:   s.Name,
				Source: s.Source,
			})
		}

		toolsByStep := make(map[string][]manifest.ToolEntry)
		for _, t := range wf.Tools {
			if res, ok := resolved[lookup.Ref{Ecosystem: t.Ecosystem, Reference: t.Reference}]; ok {
				key := stepKey(t.JobName, t.StepName)
				toolsByStep[key] = append(toolsByStep[key], manifest.ToolEntry{
					Ecosystem: t.Ecosystem,
					Reference: t.Reference,
					Hash:      res.Hash,
					Algorithm: res.Algorithm,
					Source:    res.Source,
				})
			}
		}

		for _, step := range wf.Steps {
			key := stepKey(step.Job, step.Name)
			se := manifest.StepEntry{
				Name:    step.Name,
				Job:     step.Job,
				Order:   step.Order,
				Tools:   toolsByStep[key],
				Secrets: secretsByStep[key],
			}
			pe.Steps = append(pe.Steps, se)
		}

		for _, u := range wf.Unsupported {
			pe.NotCovered = append(pe.NotCovered, manifest.NotCoveredEntry{Ecosystem: u.Ecosystem, Declaration: u.Raw, Reason: u.Reason})
		}
		lf.Pipelines = append(lf.Pipelines, pe)
	}

	return lf
}
