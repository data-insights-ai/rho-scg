package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/policy"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
)

// Notices alone never fail a check; a policy that blocks one does, until
// somebody records why it is accepted.
func TestCheck_AppliesThePolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scg.lock")
	lf := testutil.Lockfile(manifest.ToolEntry{Ecosystem: "npm", Reference: "left-pad@1.3.0", Hash: "sha512-YWJj", Algorithm: "sha512"})
	if err := testutil.Signer(t).SignLockfile(t.Context(), lf); err != nil {
		t.Fatal(err)
	}
	if err := manifest.WriteLockfile(path, lf); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-YWJj"}}}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/resolve/batch" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"hash":"sha512-YWJj","algorithm":"sha512","published_at":"2020-01-01T00:00:00Z","notices":[{"kind":"yanked","detail":"withdrawn"}]}`))
	}))
	defer srv.Close()
	t.Setenv("SCG_PLATFORM_URL", srv.URL)

	sarif := filepath.Join(dir, "out.sarif")
	const block = "version: 1\nrules: {yanked: block}\n"
	for name, tt := range map[string]struct {
		policy string
		code   int
	}{
		"no policy":       {"", ExitClean},
		"a policy asks":   {"version: 1", ExitClean},
		"a policy blocks": {block, ExitFinding},
		"accepted":        {block + "exceptions: [{package: 'npm:left-pad', rule: yanked, reason: replaced soon}]", ExitClean},
		"unreadable":      {"version: one", ExitOperational},
	} {
		if err := os.Remove(filepath.Join(dir, policy.FileName)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if tt.policy != "" {
			write(policy.FileName, tt.policy)
		}
		out, err := doCheckDetailed(t.Context(), slog.New(slog.DiscardHandler), dir, filepath.Join(dir, ".github", "workflows"), path, sarif)
		if code := exitCodeFor(err); code != tt.code {
			t.Errorf("%s: exit code %d (%v), want %d", name, code, err, tt.code)
		}
		if tt.code != ExitFinding {
			continue
		}
		report, _ := os.ReadFile(sarif)
		if len(out.Refused) != 1 || !strings.Contains(string(report), `"ruleId": "SCG004"`) {
			t.Errorf("%s: %+v, not in the SARIF report", name, out.Refused)
		}
	}
}
