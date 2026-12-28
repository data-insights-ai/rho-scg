package drift

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// The lockfile records one entry per step, so a single action used in four
// steps was resolved four times — four requests to ask one question, against a
// budget of twenty an hour.
func TestDetectDrift_ResolvesEachReferenceOnce(t *testing.T) {
	entry := manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		Hash: "abc123", Algorithm: "sha1",
	}
	lf := testutil.Lockfile(entry, entry, entry, entry)

	r := &testutil.CountingResolver{Hash: "abc123"}
	_, warnings, _ := Detect(context.Background(), lf,
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: r}, slog.New(slog.DiscardHandler))
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if got := r.Calls.Load(); got != 1 {
		t.Errorf("resolved %d times for 4 entries of one reference, want 1", got)
	}
}

// Every entry must still be compared, even though each reference is resolved
// once — deduplicating the requests must not deduplicate the findings.
func TestDetectDrift_ComparesEveryEntry(t *testing.T) {
	entry := manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		Hash: "locked-hash", Algorithm: "sha1",
	}
	lf := testutil.Lockfile(entry, entry, entry)

	r := &testutil.CountingResolver{Hash: "different-hash"}
	drift, _, _ := Detect(context.Background(), lf,
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: r}, slog.New(slog.DiscardHandler))
	if len(drift) != 3 {
		t.Errorf("found %d drift results, want 3 (one per entry)", len(drift))
	}
}

// A stale answer matching a stale lockfile is not evidence: both sides came
// from the same unrefreshed record. Reporting it as verified is exactly how a
// green check appeared over references that had in fact moved.
func TestDetectDrift_StaleDataIsNotVerified(t *testing.T) {
	entry := manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		Hash: "abc123", Algorithm: "sha1",
	}
	lf := testutil.Lockfile(entry)

	r := &testutil.CountingResolver{Hash: "abc123", Stale: true, Age: 72 * time.Hour}
	drift, warnings, _ := Detect(context.Background(), lf,
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: r}, slog.New(slog.DiscardHandler))
	if len(drift) != 0 {
		t.Error("stale data must not be reported as drift — nothing was actually compared")
	}
	if len(warnings) != 1 {
		t.Fatalf("stale data must produce a warning, got %v", warnings)
	}
	if !strings.Contains(warnings[0], "stale") {
		t.Errorf("warning should say the data is stale, got: %q", warnings[0])
	}
}

// A hijacked tag is the attack this product exists to catch.
func TestDetectDrift_DetectsHijackedTag(t *testing.T) {
	mock := testutil.NewMockResolver()
	hijack := &testutil.DriftResolver{
		Original: mock,
		Hijacked: "actions/checkout@v4",
		FakeHash: "0000000000000000000000000000000000000000",
	}

	lf := testutil.Lockfile(
		manifest.ToolEntry{Ecosystem: "github_action", Reference: "actions/checkout@v4",
			Hash: "b4ffde65f46336ab88eb53be808477a3936bae11", Algorithm: "sha1"},
		manifest.ToolEntry{Ecosystem: "github_action", Reference: "actions/setup-go@v5",
			Hash: "0aaccfd150a27a34a12cf405e5a1e58deff3170e", Algorithm: "sha1"},
	)

	drift, warnings, _ := Detect(context.Background(), lf,
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: hijack}, slog.New(slog.DiscardHandler))
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(drift) != 1 {
		t.Fatalf("found %d drift results, want exactly 1", len(drift))
	}
	if drift[0].Reference != "actions/checkout@v4" {
		t.Errorf("drift reported on %q, want actions/checkout@v4", drift[0].Reference)
	}
}

// A resolver failure is a warning, not an abort: one broken reference must not
// hide the state of every other one.
func TestDetectDrift_ResolverFailureBecomesWarning(t *testing.T) {
	lf := testutil.Lockfile(manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		Hash: "abc", Algorithm: "sha1",
	})

	r := &testutil.CountingResolver{Err: errors.New("platform unavailable")}
	drift, warnings, _ := Detect(context.Background(), lf,
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: r}, slog.New(slog.DiscardHandler))
	if len(drift) != 0 {
		t.Error("a failed resolution is not drift")
	}
	if len(warnings) != 1 {
		t.Fatalf("want one warning, got %v", warnings)
	}
}

// An unknown ecosystem must be reported, not silently treated as verified.
func TestDetectDrift_UnknownEcosystemWarns(t *testing.T) {
	lf := testutil.Lockfile(manifest.ToolEntry{
		Ecosystem: "cargo", Reference: "serde@1.0", Hash: "abc", Algorithm: "sha256",
	})

	_, warnings, _ := Detect(context.Background(), lf,
		map[api.Ecosystem]resolver.Resolver{}, slog.New(slog.DiscardHandler))
	if len(warnings) != 1 || !strings.Contains(warnings[0], "cargo") {
		t.Errorf("want a warning naming the unknown ecosystem, got %v", warnings)
	}
}

func TestCollectUniqueRefs(t *testing.T) {
	a := manifest.ToolEntry{Ecosystem: "github_action", Reference: "actions/checkout@v4", Hash: "h"}
	b := manifest.ToolEntry{Ecosystem: "npm", Reference: "left-pad@1.0.0", Hash: "h"}
	lf := testutil.Lockfile(a, b, a, a)

	refs, counts := refs(lf)
	if len(refs) != 2 {
		t.Fatalf("got %d unique refs, want 2", len(refs))
	}
	if counts[lookup.Ref{Ecosystem: "github_action", Reference: "actions/checkout@v4"}] != 3 {
		t.Errorf("checkout should cover 3 entries, got %d",
			counts[lookup.Ref{Ecosystem: "github_action", Reference: "actions/checkout@v4"}])
	}
}

// A check with several tools costs one request: the batch endpoint answers
// them all and the per-reference lookups come from the cache. A platform
// without the endpoint is asked one by one.
func TestDetectDrift_OneRequestPerLockfile(t *testing.T) {
	var batch, single atomic.Int32
	hasBatch := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/resolve/batch" && hasBatch:
			batch.Add(1)
			var req struct {
				Refs []api.BatchRef `json:"refs"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var items []map[string]any
			for _, ref := range req.Refs {
				items = append(items, map[string]any{"ecosystem": ref.Ecosystem, "reference": ref.Reference, "hash": "h-" + ref.Reference, "algorithm": "sha1", "resolved_at": "2026-09-20T00:00:00Z", "stale": false, "age_seconds": 5})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": items})
		case r.URL.Path == "/v1/resolve/batch":
			http.NotFound(w, r)
		default:
			single.Add(1)
			ref := r.URL.Path[len("/v1/resolve/github_action/"):]
			_ = json.NewEncoder(w).Encode(map[string]any{"hash": "h-" + ref, "algorithm": "sha1", "resolved_at": "2026-09-20T00:00:00Z", "stale": false, "age_seconds": 5})
		}
	}))
	defer srv.Close()
	lf := testutil.Lockfile(
		manifest.ToolEntry{Ecosystem: "github_action", Reference: "a/one@v1", Hash: "h-a/one@v1", Algorithm: "sha1"},
		manifest.ToolEntry{Ecosystem: "github_action", Reference: "a/two@v1", Hash: "h-a/two@v1", Algorithm: "sha1"},
		manifest.ToolEntry{Ecosystem: "github_action", Reference: "a/three@v1", Hash: "old", Algorithm: "sha1"},
	)
	run := func() ([]Result, []string) {
		client := platform.NewClient(srv.URL, "")
		resolvers := map[api.Ecosystem]resolver.Resolver{
			api.EcoGitHubAction: platform.NewResolver(client, api.EcoGitHubAction),
		}
		drift, warnings, _ := Detect(context.Background(), lf, resolvers, slog.New(slog.DiscardHandler))
		return drift, warnings
	}
	drift, warnings := run()
	if batch.Load() != 1 || single.Load() != 0 {
		t.Fatalf("batch %d single %d; want one batch request and nothing else", batch.Load(), single.Load())
	}
	if len(drift) != 1 || drift[0].Reference != "a/three@v1" || len(warnings) != 0 {
		t.Fatalf("drift = %v warnings = %v", drift, warnings)
	}
	hasBatch = false
	drift, _ = run()
	if single.Load() != 3 || len(drift) != 1 {
		t.Fatalf("fallback: %d single requests, drift %v", single.Load(), drift)
	}
}

// An answer without a digest says nothing: neither verified nor changed.
func TestDetectDrift_AnswerWithoutDigest(t *testing.T) {
	lf := testutil.Lockfile(manifest.ToolEntry{Ecosystem: "github_action", Reference: "actions/checkout@v4", Hash: "abc123", Algorithm: "sha1"})
	results, warnings, _ := Detect(t.Context(), lf,
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: &testutil.CountingResolver{}}, slog.New(slog.DiscardHandler))
	if len(results) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "no digest") {
		t.Errorf("%+v, %q", results, warnings)
	}
}
