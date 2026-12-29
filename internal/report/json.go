package report

import (
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/advise"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/parser"
)

// Document is the structured output format for --json mode.
type Document struct {
	// SchemaVersion changes when a field is renamed or removed; additions
	// keep it. Consumers pin what they parse.
	SchemaVersion int    `json:"schema_version"`
	Command       string `json:"command"`
	Status        string `json:"status"` // "ok", "drift_detected", "baseline_outdated", "refused_by_policy", "violations_found", "issues_found", "ask", "blocked", "error"
	ExitCode      int    `json:"exit_code"`

	// Init fields
	Pipelines int `json:"pipelines,omitempty"`
	Tools     int `json:"tools,omitempty"`
	Steps     int `json:"steps,omitempty"`
	Secrets   int `json:"secrets,omitempty"`

	// Check fields
	Summary    *Summary        `json:"summary,omitempty"`
	Drift      []documentDrift `json:"drift,omitempty"`
	Unverified []string        `json:"unverified,omitempty"`
	// Notices are reasons to look at a dependency; they do not fail a check.
	Notices []documentNotice `json:"notices,omitempty"`
	// Refused are what a policy blocks, Accepted what an exception lets pass.
	Refused  []documentNotice `json:"refused,omitempty"`
	Accepted []documentNotice `json:"accepted,omitempty"`
	// Record is what check --record had signed.
	Record *DocumentRecord `json:"record,omitempty"`
	// Changes are the differences between project and baseline, NotCovered the
	// dependencies nothing is checked for.
	Changes    []documentChange `json:"changes,omitempty"`
	NotCovered []documentGap    `json:"not_covered,omitempty"`

	// Advice is what add found out about each package.
	Advice []advise.Answer `json:"advice,omitempty"`
	// Dependencies says whether what the packages bring along was checked too:
	// "checked", or why not.
	Dependencies string `json:"dependencies,omitempty"`

	// Scope fields
	Tool          string            `json:"tool,omitempty"`
	ProfileSource string            `json:"profile_source,omitempty"`
	Violations    []SecretViolation `json:"violations,omitempty"`

	// Audit fields
	AuditDrift      []documentDrift   `json:"audit_drift,omitempty"`
	AuditViolations []SecretViolation `json:"audit_violations,omitempty"`
	Skipped         []string          `json:"skipped,omitempty"`

	// Error
	Error string `json:"error,omitempty"`
}

// DriftEntries converts drift findings for --json output.
func DriftEntries(results []drift.Result) []documentDrift {
	var out []documentDrift
	for _, d := range results {
		out = append(out, documentDrift{Ecosystem: d.Ecosystem, Reference: d.Reference, LockedHash: d.LockedHash, LiveHash: d.LiveHash, Severity: "critical", Detail: d.Detail})
	}
	return out
}

// documentChange is a dependency added to or removed from the project since the
// baseline was recorded. Kind is "added", "removed", "uncovered",
// "altered", "moved" or "unclear".
type documentChange struct {
	Kind      string `json:"kind"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Reference string `json:"reference"`
	Where     string `json:"where,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func ChangeEntries(changes []selection.Change) []documentChange {
	var out []documentChange
	for _, c := range changes {
		out = append(out, documentChange{Kind: c.Kind, Ecosystem: c.Ecosystem, Reference: c.Reference, Where: c.Where, Reason: c.Reason})
	}
	return out
}

// documentGap is a declared dependency without a digest to check.
type documentGap struct {
	Ecosystem   string `json:"ecosystem,omitempty"`
	Declaration string `json:"declaration"`
	Reason      string `json:"reason"`
}

func GapEntries(refs []parser.UnsupportedRef) []documentGap {
	var out []documentGap
	for _, u := range refs {
		out = append(out, documentGap{Ecosystem: u.Ecosystem, Declaration: u.Raw, Reason: u.Reason})
	}
	return out
}

type documentNotice struct {
	Ecosystem string `json:"ecosystem"`
	Reference string `json:"reference"`
	Kind      string `json:"kind"`
	Detail    string `json:"detail"`
	// Policy is whose policy judged it: "organization" or "repository".
	Policy     string `json:"policy,omitempty"`
	Accepted   string `json:"accepted,omitempty"`
	AcceptedBy string `json:"accepted_by,omitempty"`
}

// DocumentRecord names a record, or says why there is none.
type DocumentRecord struct {
	ID         string    `json:"id,omitempty"`
	RecordedAt time.Time `json:"recorded_at,omitzero"`
	File       string    `json:"file,omitempty"`
	Error      string    `json:"error,omitempty"`
}

func NoticeEntries(notices []drift.Notice) []documentNotice {
	var out []documentNotice
	for _, n := range notices {
		out = append(out, documentNotice{n.Ecosystem, n.Reference, n.Kind, n.Detail, n.Source, n.Accepted, n.AcceptedBy})
	}
	return out
}

// Summary counts what a check looked at.
type Summary struct {
	Total      int `json:"total"`
	Verified   int `json:"verified"`
	Drifted    int `json:"drifted"`
	Unverified int `json:"unverified"`
}

// documentDrift is a drift finding in JSON output.
type documentDrift struct {
	Ecosystem  string `json:"ecosystem"`
	Reference  string `json:"reference"`
	LockedHash string `json:"locked_hash"`
	LiveHash   string `json:"live_hash"`
	Severity   string `json:"severity"`
	Detail     string `json:"detail"`
}

// SecretViolation is a secret violation in JSON output.
type SecretViolation struct {
	Step    string `json:"step"`
	Secret  string `json:"secret"`
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
	Tool    string `json:"tool"`
}

// WriteDocument writes the result as formatted JSON to stdout.
// SchemaVersion is the current --json output schema.
const SchemaVersion = 1

// machineOut is where --json writes: stdout as it was before HumanToStderr
// diverted the human-readable report. A consumer parsing the output must
// get the JSON document and nothing else.
var machineOut io.Writer

// HumanToStderr sends everything the command prints for people to stderr
// for the duration of fn, so --json leaves stdout to the JSON document.
func HumanToStderr(fn func()) {
	saved := os.Stdout
	machineOut = saved
	os.Stdout = os.Stderr
	defer func() { os.Stdout = saved; machineOut = nil }()
	fn()
}

func WriteDocument(result *Document) {
	result.SchemaVersion = SchemaVersion
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		Printf(os.Stderr, "json marshal error: %v\n", err)
		return
	}
	w := machineOut
	if w == nil {
		w = os.Stdout
	}
	Println(w, string(data))
}

func WriteJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
