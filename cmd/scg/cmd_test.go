package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// A signed, verifying lockfile with no drift must exit clean.
func TestDoCheck_CleanRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scg.lock")

	signer := testutil.Signer(t)
	lf := testutil.Lockfile(manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		Hash: "abc123", Algorithm: "sha1",
	})
	if err := signer.SignLockfile(context.Background(), lf); err != nil {
		t.Fatal(err)
	}
	if err := manifest.WriteLockfile(path, lf); err != nil {
		t.Fatal(err)
	}

	// Point the CLI at a platform that agrees with the lockfile.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"hash":"abc123","algorithm":"sha1","stale":false}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)

	workflows := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(workflows, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workflows, "ci.yml"), []byte("jobs: {a: {steps: [{uses: actions/checkout@v4}]}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := doCheck(context.Background(), slog.New(slog.DiscardHandler), dir, workflows, path, ""); err != nil {
		t.Fatalf("a clean lockfile must verify: %v", err)
	}
}

// An unsigned lockfile must be refused outright.
func TestDoCheck_RejectsUnsignedLockfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scg.lock")

	lf := testutil.Lockfile(manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "x@v1", Hash: "h", Algorithm: "sha1",
	})
	if err := manifest.WriteLockfile(path, lf); err != nil {
		t.Fatal(err)
	}

	err := doCheck(context.Background(), slog.New(slog.DiscardHandler), "", "", path, "")
	if err == nil {
		t.Fatal("an unsigned lockfile must not verify")
	}
	if !strings.Contains(err.Error(), "not signed") {
		t.Errorf("error should say the lockfile is unsigned, got: %v", err)
	}
}

// The tamper-then-resign attack, end to end through doCheck.
func TestDoCheck_RejectsForeignSignature(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scg.lock")

	_, attackerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lf := testutil.Lockfile(manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "x@v1",
		Hash: "deadbeef", Algorithm: "sha1",
	})
	data, err := manifest.CanonicalJSON(lf)
	if err != nil {
		t.Fatal(err)
	}
	pub := attackerKey.Public().(ed25519.PublicKey)
	lf.Signature = &manifest.Signature{
		Algorithm: manifest.AlgorithmPlatform,
		Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(attackerKey, data)),
		PublicKey: base64.StdEncoding.EncodeToString(pub),
	}
	if err := manifest.WriteLockfile(path, lf); err != nil {
		t.Fatal(err)
	}

	if err := doCheck(context.Background(), slog.New(slog.DiscardHandler), "", "", path, ""); err == nil {
		t.Fatal("a lockfile signed by an attacker-generated key must not verify")
	}
}

// A missing lockfile is an ordinary, explainable failure.
func TestDoCheck_MissingLockfile(t *testing.T) {
	err := doCheck(context.Background(), slog.New(slog.DiscardHandler), "", "", filepath.Join(t.TempDir(), "absent.lock"), "")
	if err == nil {
		t.Fatal("a missing lockfile must be an error")
	}
}

func TestBuildResolvers_CoversEveryLockedEcosystem(t *testing.T) {
	resolvers := buildResolvers()
	for _, eco := range []api.Ecosystem{
		api.EcoGitHubAction, api.EcoDocker, api.EcoPyPI, api.EcoNPM,
	} {
		r, ok := resolvers[eco]
		if !ok {
			t.Errorf("no resolver for %q; entries in that ecosystem would go unchecked", eco)
			continue
		}
		if r.Ecosystem() != eco {
			t.Errorf("resolver for %q reports ecosystem %q", eco, r.Ecosystem())
		}
	}
}

func TestDoIntel_RendersEvents(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`[{"id":"e1","type":"drift","severity":"critical",
			"ecosystem":"github_action","tool":"actions/checkout@v4","summary":"tag moved"}]`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)

	if err := doIntel(context.Background(), intelOptions{limit: 5}); err != nil {
		t.Fatalf("doIntel: %v", err)
	}
	if err := doIntel(context.Background(), intelOptions{limit: 5, jsonOut: true}); err != nil {
		t.Fatalf("doIntel --json: %v", err)
	}
}

// audit is the command teams run in CI where secrets are actually present, so
// it has to work end to end without a lockfile as well as with one.
func TestDoAudit_WithoutLockfile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"tool":"actions/checkout","risk_tier":1,
			"required_secrets":[],"forbidden_patterns":[]}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)

	mock := testutil.NewMockResolver()
	out, err := doAuditDetailed(context.Background(), slog.New(slog.DiscardHandler), testutil.TestdataDir(),
		filepath.Join(t.TempDir(), "absent.lock"),
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: mock})
	// Without a baseline nothing was compared. The audit still runs its
	// secret layer, but it must not report that as a clean result.
	if err == nil {
		t.Fatal("an audit without a baseline is incomplete, not clean")
	}
	if exitCodeFor(err) != 2 {
		t.Fatalf("incompleteness is operational (exit 2), got %d for %v", exitCodeFor(err), err)
	}
	if len(out.Skipped) == 0 {
		t.Fatal("the audit should name what it could not check")
	}
	found := false
	for _, s := range out.Skipped {
		if strings.Contains(s, "no baseline") {
			found = true
		}
	}
	if !found {
		t.Fatalf("skipped = %v, want the missing baseline named", out.Skipped)
	}
}

// A forbidden secret that is actually present in the environment is a finding,
// and audit must report it rather than exit clean.
func TestDoAudit_ReportsForbiddenSecretInEnvironment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"tool":"actions/checkout","risk_tier":3,
			"required_secrets":[],
			"forbidden_patterns":[{"pattern":"^SCG_AUDIT_TEST_TOKEN$","reason":"not needed by checkout"}]}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)
	t.Setenv("SCG_AUDIT_TEST_TOKEN", "super-secret-value")

	mock := testutil.NewMockResolver()
	err := doAudit(context.Background(), slog.New(slog.DiscardHandler), testutil.TestdataDir(),
		filepath.Join(t.TempDir(), "absent.lock"),
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: mock})
	if err == nil {
		t.Fatal("a forbidden secret present in the environment must be reported")
	}
	// The value must never appear in the message; only the name.
	if strings.Contains(err.Error(), "super-secret-value") {
		t.Error("the secret VALUE must never be echoed, only its name")
	}
}

// A malformed profile pattern is an operational failure, not a clean run: the
// control could not be applied, so nothing was actually checked.
func TestDoAudit_MalformedProfilePatternIsOperational(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"tool":"actions/checkout","risk_tier":3,
			"required_secrets":[],
			"forbidden_patterns":[{"pattern":"([unclosed","reason":"broken rule"}]}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)

	mock := testutil.NewMockResolver()
	err := doAudit(context.Background(), slog.New(slog.DiscardHandler), testutil.TestdataDir(),
		filepath.Join(t.TempDir(), "absent.lock"),
		map[api.Ecosystem]resolver.Resolver{api.EcoGitHubAction: mock})
	if err == nil {
		t.Fatal("a profile with an uncompilable pattern must not report a clean audit")
	}
	if exitCodeFor(err) != ExitOperational {
		t.Errorf("exit code = %d, want %d — a broken rule is our problem, not a finding",
			exitCodeFor(err), ExitOperational)
	}
}

func TestDoAudit_MissingWorkflowDir(t *testing.T) {
	err := doAudit(context.Background(), slog.New(slog.DiscardHandler),
		filepath.Join(t.TempDir(), "no-such-dir"), "scg.lock",
		map[api.Ecosystem]resolver.Resolver{})
	if err == nil {
		t.Fatal("a missing workflow directory must be an error")
	}
}

func TestDoCheck_WritesSARIFFile(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "scg.lock")
	sarifPath := filepath.Join(dir, "scg.sarif")

	signer := testutil.Signer(t)
	lf := testutil.Lockfile(manifest.ToolEntry{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		Hash: "locked", Algorithm: "sha1",
	})
	if err := signer.SignLockfile(context.Background(), lf); err != nil {
		t.Fatal(err)
	}
	if err := manifest.WriteLockfile(lockPath, lf); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"hash":"MOVED","algorithm":"sha1","stale":false}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)

	// Drift is expected; the report must be written regardless.
	_ = doCheck(context.Background(), slog.New(slog.DiscardHandler), "", "", lockPath, sarifPath)

	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("SARIF file was not written: %v", err)
	}
	if !strings.Contains(string(data), report.RuleDrift) {
		t.Errorf("SARIF report does not contain the drift finding:\n%s", data)
	}
}
