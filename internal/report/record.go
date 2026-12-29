package report

import (
	"io"
	"strings"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/rules"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
)

// RecordMade says that a check was recorded.
func RecordMade(w io.Writer, r record.Record, file string) {
	Success(w, "Recorded for %s as %s, result: %s", printable(r.Organization), printable(r.ID), printable(r.Report.Result))
	for _, left := range r.Report.Unnamed {
		Printf(w, "    %s\n", Dim(printable(left)))
	}
	if file != "" {
		Printf(w, "    %s\n", Dim("Signed record in "+file+"; read it with: scg record verify "+file))
	}
}

// Record shows a record whose signature was verified: what the organization
// reported, and apart from it what the platform itself knew.
func Record(w io.Writer, r record.Record) {
	line := func(name, value string) {
		if value != "" {
			Printf(w, "    %-13s %s\n", name, printable(value))
		}
	}
	list := func(title string, texts []string) {
		if len(texts) == 0 {
			return
		}
		Printf(w, "    %s (%d):\n", title, len(texts))
		for _, t := range texts {
			Printf(w, "      %s\n", printable(t))
		}
	}
	Success(w, "Signed by the SCG platform")
	line("Record", r.ID)
	line("Organization", r.Organization)
	line("Recorded at", stamp(r.RecordedAt))
	line("With the key", r.RecordedBy)

	got := r.Report
	Printf(w, "\n  %s\n", Bold("What the organization reported (its own word, not checked by the platform)"))
	line("Repository", got.Repo)
	line("Commit", got.Commit)
	line("Checked at", stamp(got.CheckedAt))
	line("With", "scg "+got.ToolVersion)
	line("Result", got.Result)
	list("Not complete, because", got.Problems)
	line("Lockfile", "sha256:"+got.LockfileSHA256)
	for _, p := range got.Policies {
		line("Policy", "of the "+p.Source+", sha256:"+p.SHA256)
	}
	counts := map[string]int{}
	for _, e := range got.Entries {
		counts[e.Status]++
	}
	Printf(w, "    %-13s %d: %d verified, %d changed, %d not verified\n", "Entries", len(got.Entries),
		counts[record.StatusVerified], counts[record.StatusChanged], len(got.Entries)-counts[record.StatusVerified]-counts[record.StatusChanged])
	for _, e := range got.Entries {
		reasons := reasonsWorthReading(e.Reasons)
		if e.Status == record.StatusVerified && len(reasons) == 0 {
			continue
		}
		Printf(w, "      %s\n", printable(e.Reference+" ("+e.Ecosystem+"): "+e.Status))
		for _, reason := range reasons {
			Printf(w, "        %s\n", printable(reason))
		}
	}
	list("Differences between project and lockfile", got.Undeclared)
	list("Not covered, so never checked", got.NotCovered)
	list("Left out of these lists", got.Unnamed)

	Printf(w, "\n  %s\n", Bold("What the platform itself knew when it signed"))
	known := map[lookup.Ref]record.Confirmation{}
	for _, c := range r.Confirmations {
		known[lookup.Ref{Ecosystem: c.Ecosystem, Reference: c.Reference}] = c
	}
	same := 0
	var other, old, unknown []string
	for _, e := range got.Entries {
		c := known[lookup.Ref{Ecosystem: e.Ecosystem, Reference: e.Reference}]
		name := e.Reference + " (" + e.Ecosystem + ")"
		switch {
		case c.Digest == "":
			unknown = append(unknown, name)
		case c.Digest != e.Digest:
			other = append(other, name+": "+c.Digest+", confirmed "+stamp(c.ConfirmedAt))
		case c.Stale:
			old = append(old, name+": confirmed "+stamp(c.ConfirmedAt))
		default:
			same++
		}
	}
	Printf(w, "    The recorded digest, lately confirmed: %d of %d entries\n", same, len(got.Entries))
	list("The recorded digest, but not confirmed lately", old)
	list("Another digest", other)
	list("Nothing", unknown)
}

// reasonsWorthReading are those that asked for something or were accepted.
func reasonsWorthReading(reasons []record.Reason) []string {
	var out []string
	for _, r := range reasons {
		text := r.Rule + ": " + r.Detail + rules.Of(r.Source)
		switch {
		case strings.TrimSpace(r.Accepted) != "":
			out = append(out, text+", "+rules.Accepted(r.Reason))
		case r.Action != policy.Allow:
			out = append(out, string(r.Action)+": "+text)
		}
	}
	return out
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "at an unknown time"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
