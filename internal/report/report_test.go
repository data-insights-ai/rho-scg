package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/scope"
	"github.com/data-insights-ai/rho-scg/parser"
)

// JSON output is what CI consumes; a malformed document breaks every
// integration downstream.
func TestWriteJSON_IsValidJSON(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	WriteDocument(&Document{Command: "check", Status: "ok", ExitCode: 0})
	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}

	var got Document
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("writeJSON produced invalid JSON: %v\n%s", err, buf.String())
	}
	if got.Command != "check" || got.ExitCode != 0 {
		t.Errorf("round-tripped to %+v", got)
	}
}

// The printers must not panic on any severity, and must write something.
func TestPrinters(t *testing.T) {
	var buf bytes.Buffer
	Success(&buf, "ok %d", 1)
	Failure(&buf, "bad %s", "thing")
	Warning(&buf, "careful")
	if buf.Len() == 0 {
		t.Fatal("the printers wrote nothing")
	}
	for _, want := range []string{"ok 1", "bad thing", "careful"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output is missing %q:\n%s", want, buf.String())
		}
	}
}

// Colour helpers must be pure string decoration — never dropping the content.
func TestColorHelpersPreserveText(t *testing.T) {
	for name, fn := range map[string]func(string) string{
		"red": Red, "yellow": yellow, "cyan": cyan, "dim": Dim, "bold": Bold,
	} {
		if got := fn("payload"); !strings.Contains(got, "payload") {
			t.Errorf("%s() dropped its text: %q", name, got)
		}
	}
	if crossMark() == "" || warnMark() == "" || checkMark() == "" {
		t.Error("status marks must not be empty")
	}
}

// SARIF is what puts findings in a repository's Security tab instead of only
// in a job log that rotates away.
func TestWriteSARIF_IsValidAndCarriesFindings(t *testing.T) {
	var buf bytes.Buffer
	drift := []drift.Result{{
		Ecosystem:  "github_action",
		Reference:  "actions/checkout@v4",
		LockedHash: "34e114876b0b",
		LiveHash:   "11d5960a3267",
	}}
	warnings := []string{"github/codeql-action@v3 — platform data is stale"}

	if err := writeSARIF(&buf, "scg.lock", drift, nil, nil, warnings); err != nil {
		t.Fatal(err)
	}

	var report struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string                `json:"ruleId"`
				Level     string                `json:"level"`
				Message   struct{ Text string } `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}

	if report.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", report.Version)
	}
	if len(report.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(report.Runs))
	}
	run := report.Runs[0]
	if len(run.Results) != 2 {
		t.Fatalf("got %d results, want 2 (one drift, one warning)", len(run.Results))
	}

	// Drift must be an error; an unverifiable entry must be a warning. Marking
	// "we could not look" as an error would put an SCG outage in the Security
	// tab as if it were an attack.
	byRule := map[string]string{}
	for _, r := range run.Results {
		byRule[r.RuleID] = r.Level
		if len(r.Locations) == 0 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "scg.lock" {
			t.Errorf("result %s has no usable location", r.RuleID)
		}
	}
	if byRule[RuleDrift] != "error" {
		t.Errorf("drift level = %q, want error", byRule[RuleDrift])
	}
	if byRule[ruleStale] != "warning" {
		t.Errorf("unverified level = %q, want warning", byRule[ruleStale])
	}

	// Every rule referenced by a result must be declared, or GitHub drops it.
	declared := map[string]bool{}
	for _, r := range run.Tool.Driver.Rules {
		declared[r.ID] = true
	}
	for id := range byRule {
		if !declared[id] {
			t.Errorf("result references rule %q which the driver does not declare", id)
		}
	}
}

// A clean run must still produce a well-formed report with an empty results
// array — a missing array reads as a malformed run, not as "no findings".
func TestWriteSARIF_CleanRunHasEmptyResultsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSARIF(&buf, "scg.lock", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("a clean run must emit an empty results array, got:\n%s", buf.String())
	}
}

// --json carries the findings themselves, not just a message: a drift
// entry names the tool, both hashes and a lower-case severity, and the
// summary counts what was looked at.
func TestJSONFindings(t *testing.T) {
	drift := DriftEntries([]drift.Result{{
		Ecosystem: "github_action", Reference: "actions/checkout@v4",
		LockedHash: "aaa", LiveHash: "bbb", Detail: "tag moved",
	}})
	if len(drift) != 1 || drift[0].Severity != "critical" || drift[0].LiveHash != "bbb" {
		t.Fatalf("drift = %+v", drift)
	}
	if DriftEntries(nil) != nil {
		t.Fatal("no findings must marshal as absent, not []")
	}
	res := &Document{Command: "check", Status: "drift_detected", ExitCode: 1,
		Summary: &Summary{Total: 3, Verified: 2, Drifted: 1}, Drift: drift, Unverified: []string{"x@1: rate limited"}}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"summary":{"total":3,"verified":2,"drifted":1,"unverified":0}`, `"severity":"critical"`, `"unverified":["x@1: rate limited"]`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %s in %s", want, raw)
		}
	}
}

// --sanitize clears variables inside scg's own process. A command that runs
// afterwards is a separate process and still sees them, so the output must
// not claim the credential was removed from anywhere else.
func TestScope_SanitizeDoesNotClaimIsolation(t *testing.T) {
	var buf bytes.Buffer
	Scope(&buf, "publish", &parser.ToolRef{Reference: "acme/linter@v1"},
		&api.ProfileResponse{RiskTier: 2},
		[]scope.Match{{Secret: "NPM_TOKEN", Pattern: "^NPM_TOKEN$", Reason: "a linter never publishes"}}, true)
	out := buf.String()
	for _, forbidden := range []string{"REMOVED", "removed from environment"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("output claims isolation with %q:\n%s", forbidden, out)
		}
	}
	for _, want := range []string{"EXPOSED", "inside scg only", "separate process"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not say %q:\n%s", want, out)
		}
	}
}
