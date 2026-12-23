package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/internal/repo"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/platform"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// doInit scans workflows, resolves via the platform, builds and signs a lockfile.
// No local graph, no DSM bootstrap — the platform handles everything.
// LockfileSigner obtains a signature for canonical lockfile bytes. Injecting it
// rather than reaching for the platform client inside doInit is what lets the
// tests run without a network: the alternative, a local fallback signer, is the
// very thing that produced unverifiable lockfiles in production.
type LockfileSigner interface {
	SignLockfile(ctx context.Context, lf *manifest.Lockfile) error
}

// platformSigner signs through the SCG platform.
type platformSigner struct{ client *platform.Client }

func (s *platformSigner) SignLockfile(ctx context.Context, lf *manifest.Lockfile) error {
	return signViaPlat(ctx, s.client, lf)
}

// newPlatformSigner builds the production signer from configuration.
func newPlatformSigner() *platformSigner {
	cfg := config.Load()
	return &platformSigner{client: platform.NewClient(cfg.PlatformBaseURL, cfg.PlatformAPIKey)}
}

func doInit(ctx context.Context, logger *slog.Logger, projectRoot, workflowDir, lockfilePath string, resolvers map[resolver.Ecosystem]resolver.Resolver, signer LockfileSigner) error {
	root := resolveProjectRoot(projectRoot, workflowDir)

	workflows, err := readProject(root, workflowDir)
	if err != nil {
		return err
	}

	uniqueTools := collectUniqueTools(workflows)
	logger.Info("found dependencies", "tools", len(uniqueTools))

	// An empty lockfile looks protective and protects nothing, so a project
	// with no supported input is told so instead of being handed one.
	if len(uniqueTools) == 0 {
		return fmt.Errorf("no supported dependencies found in %q\n"+
			"scg reads .github/workflows/*.yml, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, "+
			"poetry.lock, uv.lock, Pipfile.lock, requirements*.txt, Dockerfile and Containerfile. "+
			"Run from your project root, or pass "+
			"-root; an empty lockfile would claim a protection it does not give", root)
	}

	elsewhere := map[uniqueRef]bool{}
	for _, wf := range workflows {
		for _, t := range wf.Tools {
			if t.Address != "" {
				elsewhere[uniqueRef{Ecosystem: t.Ecosystem, Reference: t.Reference}] = true
			}
		}
	}
	resolved, private, err := resolveTools(ctx, logger, uniqueTools, elsewhere, resolvers)
	if err != nil {
		return err
	}
	moveUnprovable(workflows, func(tool parser.ToolRef, _ string) (string, bool) {
		u := uniqueRef{Ecosystem: tool.Ecosystem, Reference: tool.Reference}
		if private[u] {
			return "", true
		}
		return resolved[u].Hash, false
	})

	for _, wf := range workflows {
		for _, t := range wf.Tools {
			if res := resolved[uniqueRef{Ecosystem: t.Ecosystem, Reference: t.Reference}]; res != nil && otherArtifact(t.Integrity, res.Hash) {
				return fmt.Errorf("%s demands another file for %s than the one npm published (%s instead of %s); no baseline is recorded from it", wf.Path, t.Reference, t.Integrity, res.Hash)
			}
		}
	}

	lf := buildLockfile(workflows, resolved)

	// The repository the lockfile belongs to, when it can be told: the
	// platform keys watches by it. Best effort; PipelineEntry.Repo is an
	// existing optional field, so older readers are unaffected.
	if name, err := repo.Detect(root, ""); err == nil {
		for i := range lf.Pipelines {
			lf.Pipelines[i].Repo = name
		}
	}

	// Sign via the platform. There is deliberately no fallback.
	//
	// The previous local fallback generated an ephemeral keypair, signed with
	// it, and discarded the private half — producing a signature nobody could
	// ever attest to, which check then reported as "Signature verified". An
	// unverifiable lockfile is worse than an unsigned one, because it claims a
	// property it does not have. If signing fails, init fails.
	if err := signer.SignLockfile(ctx, lf); err != nil {
		return operational("cannot sign lockfile: %w\n"+
			"scg init will not write an unsigned lockfile. Check connectivity to "+
			"the SCG platform, or set SCG_API_KEY if you are rate limited", err)
	}

	if err := manifest.WriteLockfile(lockfilePath, lf); err != nil {
		return err
	}

	printInitSummary(os.Stdout, workflows, resolved, lockfilePath)
	return nil
}

// signViaPlat sends the lockfile content to the platform for signing.
//
// The bytes come from manifest.CanonicalJSON, not a local re-implementation.
// This function previously marshalled its own stripped copy, which agreed with
// the canonical form only by coincidence: the first added or reordered field
// would have made every lockfile signed here fail verification everywhere.
func signViaPlat(ctx context.Context, client *platform.Client, lf *manifest.Lockfile) error {
	data, err := manifest.CanonicalJSON(lf)
	if err != nil {
		return fmt.Errorf("marshal for signing: %w", err)
	}

	sig, err := client.Sign(ctx, data)
	if err != nil {
		return err
	}

	// Refuse a signature this build cannot anchor. Storing one would only
	// defer the failure to check, on someone else's machine.
	if sig.Algorithm != manifest.AlgorithmPlatform {
		return fmt.Errorf("platform returned unexpected signature algorithm %q, want %q",
			sig.Algorithm, manifest.AlgorithmPlatform)
	}

	lf.Signature = &manifest.Signature{
		Algorithm: sig.Algorithm,
		Value:     sig.Value,
		PublicKey: sig.PublicKey,
	}
	return nil
}

// collectUniqueTools lists each dependency once. Ecosystem and reference together
// are its identity: two registries can hold the same name and version.
func collectUniqueTools(workflows []*parser.WorkflowFile) []uniqueRef {
	seen := map[uniqueRef]bool{}
	var tools []uniqueRef
	for _, wf := range workflows {
		for _, t := range wf.Tools {
			if u := (uniqueRef{Ecosystem: t.Ecosystem, Reference: t.Reference}); !seen[u] {
				seen[u] = true
				tools = append(tools, u)
			}
		}
	}
	slices.SortFunc(tools, compareRefs)
	return tools
}

func compareRefs(a, b uniqueRef) int {
	return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Reference, b.Reference))
}

// resolveTools resolves every dependency via the platform, or says of all of
// them that failed why. A digest the platform has not confirmed lately is no
// baseline: check would refuse to compare with it. One from elsewhere that the
// platform does not know is private, which is no failure.
func resolveTools(
	ctx context.Context, logger *slog.Logger, tools []uniqueRef, elsewhere map[uniqueRef]bool, resolvers map[resolver.Ecosystem]resolver.Resolver,
) (resolved map[uniqueRef]*resolver.Resolution, private map[uniqueRef]bool, err error) {
	resolved, private = make(map[uniqueRef]*resolver.Resolution, len(tools)), map[uniqueRef]bool{}
	results := resolveUnique(ctx, tools, resolvers, logger)
	var errs []error
	for _, u := range tools {
		switch got := results[u]; {
		case elsewhere[u] && errors.Is(got.err, platform.ErrNotFound):
			private[u] = true
		case got.err != nil:
			errs = append(errs, fmt.Errorf("resolve %s: %w", u.Reference, got.err))
		case got.stale:
			errs = append(errs, operational("resolve %s: the platform last confirmed it %s ago and could not do so now", u.Reference, got.staleAge.Round(time.Minute)))
		default:
			resolved[u] = got.resolution
		}
	}
	return resolved, private, errors.Join(errs...)
}

// buildLockfile constructs a Lockfile from parsed workflows and resolved digests.
func buildLockfile(workflows []*parser.WorkflowFile, resolved map[uniqueRef]*resolver.Resolution) *manifest.Lockfile {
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
			if res, ok := resolved[uniqueRef{Ecosystem: t.Ecosystem, Reference: t.Reference}]; ok {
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

// extractBaseRef strips @version from a reference.
func extractBaseRef(reference string) string {
	if idx := strings.LastIndex(reference, "@"); idx >= 0 {
		return reference[:idx]
	}
	return reference
}

func printInitSummary(w io.Writer, workflows []*parser.WorkflowFile, resolved map[uniqueRef]*resolver.Resolution, lockfilePath string) {
	outf(w, "\n  Resolving digests:\n")
	for _, u := range slices.SortedFunc(maps.Keys(resolved), compareRefs) {
		res := resolved[u]
		printSuccess(w, "%-40s %s", u.Reference, dim(res.Algorithm+":"+res.Hash[:min(len(res.Hash), 16)]))
	}

	outf(w, "\n  Written: %s (%d entries, signed)\n", bold(lockfilePath), len(resolved))

	// What the baseline does not cover is part of the baseline's meaning.
	printNotCovered(w, workflows)
	if note := pythonCoverageNote(workflows); note != "" {
		outf(w, "%s", note)
	}
	outln(w)
}

// printNotCovered lists the dependencies nothing is checked for.
func printNotCovered(w io.Writer, workflows []*parser.WorkflowFile) {
	var unsupported []parser.UnsupportedRef
	for _, wf := range workflows {
		unsupported = append(unsupported, wf.Unsupported...)
	}
	if len(unsupported) == 0 {
		return
	}
	outf(w, "\n  Not covered (%d), so never checked:\n", len(unsupported))
	for _, u := range unsupported {
		printWarning(w, "%-40s %s", u.Raw, dim(u.Reason))
	}
}

// pythonCoverageNote warns a project whose only Python input is a
// requirements file. That file names what somebody asked for, not what pip
// installed: four requirements can become two hundred packages in the
// environment, and the baseline covers the four. Saying nothing would let
// a user believe their Python dependencies are checked when almost none of
// them are. A lock file is the fix, and it is one command away.
func pythonCoverageNote(workflows []*parser.WorkflowFile) string {
	requirements, locked := 0, false
	for _, wf := range workflows {
		switch filepath.Base(wf.Path) {
		case "poetry.lock", "uv.lock", "Pipfile.lock":
			locked = true
		default:
			if strings.HasPrefix(filepath.Base(wf.Path), "requirements") {
				requirements += len(wf.Tools)
			}
		}
	}
	if locked || requirements == 0 {
		return ""
	}
	return fmt.Sprintf("\n  Python coverage: this baseline records the %d requirement(s) you pinned,\n"+
		"  not the packages pip installs underneath them. Those are usually the\n"+
		"  larger number and are not checked. Produce a lock file and rerun scg init:\n"+
		"    uv lock            (or)    pip-compile requirements.in\n"+
		"    poetry lock        (or)    pipenv lock\n", requirements)
}
