package baseline

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

func TestParseAndCollect(t *testing.T) {
	workflows, err := project.ReadWorkflows(testutil.TestdataDir())
	if err != nil {
		t.Fatal(err)
	}

	if len(workflows) == 0 {
		t.Fatal("expected at least one workflow")
	}

	tools := Tools(workflows)
	if len(tools) == 0 {
		t.Fatal("expected at least one tool reference")
	}

	// ci.yml has: actions/checkout@v4, actions/setup-go@v5,
	// aquasecurity/trivy-action@v1, docker/build-push-action@v5
	if len(tools) != 4 {
		t.Errorf("expected 4 unique tools, got %d", len(tools))
		for _, ref := range tools {
			t.Logf("  tool: %v", ref)
		}
	}

	// Verify checkout appears once despite being in two steps.
	if !slices.Contains(tools, lookup.Ref{Ecosystem: "github_action", Reference: "actions/checkout@v4"}) {
		t.Error("expected actions/checkout@v4 in tools")
	}
}

func TestResolveTools(t *testing.T) {
	tools := []lookup.Ref{{Ecosystem: "github_action", Reference: "actions/checkout@v4"}, {Ecosystem: "github_action", Reference: "actions/setup-go@v5"}}

	mock := testutil.NewMockResolver()
	resolvers := map[api.Ecosystem]resolver.Resolver{
		api.EcoGitHubAction: mock,
	}
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	resolved, _, err := resolveTools(ctx, logger, tools, nil, resolvers)
	if err != nil {
		t.Fatal(err)
	}

	if len(resolved) != 2 {
		t.Fatalf("expected 2 resolutions, got %d", len(resolved))
	}

	r := resolved[tools[0]]
	if r.Hash != "b4ffde65f46336ab88eb53be808477a3936bae11" {
		t.Errorf("unexpected hash: %s", r.Hash)
	}
}

func TestBuildLockfile(t *testing.T) {
	workflows, err := project.ReadWorkflows(testutil.TestdataDir())
	if err != nil {
		t.Fatal(err)
	}

	mock := testutil.NewMockResolver()
	resolvers := map[api.Ecosystem]resolver.Resolver{
		api.EcoGitHubAction: mock,
	}
	tools := Tools(workflows)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	resolved, _, err := resolveTools(ctx, logger, tools, nil, resolvers)
	if err != nil {
		t.Fatal(err)
	}

	lf := buildLockfile(workflows, resolved)

	if lf.Version != manifest.CurrentVersion {
		t.Errorf("expected version %d, got %d", manifest.CurrentVersion, lf.Version)
	}

	if len(lf.Pipelines) == 0 {
		t.Fatal("expected at least one pipeline")
	}

	// Verify it serializes to valid JSON.
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("empty JSON output")
	}

	// Verify it round-trips.
	var lf2 manifest.Lockfile
	if err := json.Unmarshal(data, &lf2); err != nil {
		t.Fatalf("round-trip failed: %v", err)
	}
	if lf2.Version != lf.Version {
		t.Error("version mismatch after round-trip")
	}
}

type missing struct{ eco api.Ecosystem }

func (m missing) Ecosystem() api.Ecosystem { return m.eco }
func (m missing) Resolve(context.Context, string) (*resolver.Resolution, error) {
	return nil, platform.ErrNotFound
}

// Whose own module is missing in Go's public database learns what to do about it.
func TestResolveTools_SaysHowToDeclareAPrivatePackage(t *testing.T) {
	for eco, hint := range map[api.Ecosystem]bool{api.EcoGo: true, api.EcoGitHubAction: false} {
		_, _, err := resolveTools(t.Context(), slog.New(slog.DiscardHandler), []lookup.Ref{{Ecosystem: string(eco), Reference: "github.com/acme/own@v1.0.0"}}, nil,
			map[api.Ecosystem]resolver.Resolver{eco: missing{eco}})
		if err == nil || strings.Contains(err.Error(), private.Undeclared) != hint {
			t.Errorf("%s: %v", eco, err)
		}
	}
}
