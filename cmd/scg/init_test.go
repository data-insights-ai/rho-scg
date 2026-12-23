package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

func TestDoInit_EndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	lockfilePath := filepath.Join(tmpDir, "scg.lock")

	mock := testutil.NewMockResolver()
	resolvers := map[api.Ecosystem]resolver.Resolver{
		api.EcoGitHubAction: mock,
	}
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	err := doInit(ctx, logger, "", testutil.TestdataDir(), lockfilePath, resolvers, testutil.Signer(t))
	if err != nil {
		t.Fatal(err)
	}

	// Verify lockfile was written.
	if _, err := os.Stat(lockfilePath); err != nil {
		t.Fatalf("lockfile not written: %v", err)
	}

	// Read and verify lockfile.
	lf, err := manifest.ReadLockfile(lockfilePath)
	if err != nil {
		t.Fatal(err)
	}

	if lf.Version != manifest.CurrentVersion {
		t.Errorf("expected version %d, got %d", manifest.CurrentVersion, lf.Version)
	}

	if lf.Signature == nil {
		t.Error("expected lockfile to be signed")
	}
	if lf.Signature != nil && lf.Signature.Algorithm != "ed25519" && lf.Signature.Algorithm != "ed25519-platform" {
		t.Errorf("expected ed25519 or ed25519-platform signature, got %s", lf.Signature.Algorithm)
	}

	if len(lf.Pipelines) == 0 {
		t.Fatal("expected at least one pipeline")
	}

	// Count total tool entries across all steps.
	totalTools := 0
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			totalTools += len(s.Tools)
		}
	}

	// ci.yml: checkout (build), setup-go, trivy-action, checkout (publish), docker-push
	// = 5 tool entries (checkout appears in 2 steps)
	if totalTools < 4 {
		t.Errorf("expected at least 4 tool entries, got %d", totalTools)
	}

	// Verify signature is valid.
	err = manifest.VerifyLockfile(lf, manifest.NewPlatformVerifier())
	if err != nil {
		t.Errorf("signature verification failed: %v", err)
	}
}

func TestDoInit_WithLockfiles(t *testing.T) {
	tmpDir := t.TempDir()
	lockfilePath := filepath.Join(tmpDir, "scg.lock")

	resolvers := testutil.NewMultiMockResolvers()
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	workflowDir := filepath.Join(testutil.TestdataMultiDir(), ".github", "workflows")
	err := doInit(ctx, logger, "", workflowDir, lockfilePath, resolvers, testutil.Signer(t))
	if err != nil {
		t.Fatal(err)
	}

	lf, err := manifest.ReadLockfile(lockfilePath)
	if err != nil {
		t.Fatal(err)
	}

	// Should have pipelines for: workflow, npm, pypi.
	if len(lf.Pipelines) < 3 {
		t.Errorf("expected at least 3 pipelines, got %d", len(lf.Pipelines))
		for _, p := range lf.Pipelines {
			t.Logf("  pipeline: %s (type=%s)", p.Path, p.Type)
		}
	}

	// Collect all ecosystem types.
	ecosystems := make(map[string]bool)
	for _, p := range lf.Pipelines {
		ecosystems[p.Type] = true
	}
	if !ecosystems["github_actions"] {
		t.Error("expected github_actions pipeline")
	}
	if !ecosystems["npm"] {
		t.Error("expected npm pipeline")
	}
	if !ecosystems["pypi"] {
		t.Error("expected pypi pipeline")
	}

	// Count total tools.
	totalTools := 0
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			totalTools += len(s.Tools)
		}
	}
	// 4 github actions + 2 npm + 3 pypi = 9 minimum (checkout appears in 2 steps = 5 + 2 + 3 = 10)
	if totalTools < 9 {
		t.Errorf("expected at least 9 total tool entries, got %d", totalTools)
	}
}

// A local project is a project, with or without CI configuration. Each of
// the supported project files alone must produce a baseline, because the
// first thing a new user has is a checkout, not a workflow.
func TestDoInit_LocalProjectWithoutWorkflows(t *testing.T) {
	files := map[string]struct{ name, content string }{
		"npm":    {"package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/ms":{"version":"2.1.3"}}}`},
		"pypi":   {"requirements.txt", "httpx==0.28.1\n"},
		"docker": {"Dockerfile", "FROM alpine:3.19\n"},
	}
	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, file.name), []byte(file.content), 0o600); err != nil {
				t.Fatal(err)
			}
			lockfilePath := filepath.Join(root, "scg.lock")
			resolvers := testutil.NewMultiMockResolvers()
			resolvers[api.EcoDocker] = &testutil.MockResolver{Resolutions: map[string]*resolver.Resolution{
				"alpine:3.19": {
					Original: "alpine:3.19", Hash: "sha256:0a1b2c3d4e5f0a1b2c3d4e5f0a1b2c3d",
					Algorithm: "sha256", Source: "mock", ResolvedAt: time.Date(2026, 3, 28, 10, 0, 0, 0, time.UTC),
				},
			}}
			err := doInit(context.Background(), slog.New(slog.DiscardHandler), root, filepath.Join(root, ".github", "workflows"),
				lockfilePath, resolvers, testutil.Signer(t))
			if err != nil {
				t.Fatalf("a project with only %s must initialize: %v", file.name, err)
			}
			lf, err := manifest.ReadLockfile(lockfilePath)
			if err != nil {
				t.Fatal(err)
			}
			if drift.Entries(lf) == 0 {
				t.Fatalf("no entries recorded for %s", file.name)
			}
		})
	}
}

// An empty project must be told so. An empty lockfile would pass every
// later check while covering nothing.
func TestDoInit_EmptyProjectWritesNoLockfile(t *testing.T) {
	root := t.TempDir()
	lockfilePath := filepath.Join(root, "scg.lock")
	err := doInit(context.Background(), slog.New(slog.DiscardHandler), root, filepath.Join(root, ".github", "workflows"),
		lockfilePath, testutil.NewMultiMockResolvers(), testutil.Signer(t))
	if err == nil {
		t.Fatal("an empty project must not produce a lockfile")
	}
	if exitCodeFor(err) != 1 {
		t.Fatalf("no supported input is a finding (exit 1), got %d", exitCodeFor(err))
	}
	if _, statErr := os.Stat(lockfilePath); statErr == nil {
		t.Fatal("a lockfile was written for a project with nothing in it")
	}
}
