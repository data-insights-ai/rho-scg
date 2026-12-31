// Package report writes results for people, as JSON and as SARIF.
package report

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/advise"
	"github.com/data-insights-ai/rho-scg/internal/audit"
	"github.com/data-insights-ai/rho-scg/internal/baseline"
	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/rules"
	"github.com/data-insights-ai/rho-scg/internal/scope"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/resolver"
)

func Audit(
	w *os.File,
	workflows []*parser.WorkflowFile,
	out audit.Outcome,
	issues int,
) {
	Printf(w, "\n  %s\n\n", Bold("SCG Audit Report"))

	totalSteps := 0
	for _, wf := range workflows {
		totalSteps += len(wf.Steps)
	}
	Printf(w, "  Pipelines: %d\n", len(workflows))
	Printf(w, "  Steps:     %d\n", totalSteps)
	Printf(w, "  Tools:     %d\n\n", len(baseline.Tools(workflows)))

	Printf(w, "  %s\n", Bold("Dependency Integrity"))
	switch {
	case out.LockedEntries == 0:
		Warning(w, "No signed baseline was compared.")
	case len(out.Drift) == 0:
		Success(w, "No drift detected in %d baseline entries.", out.LockedEntries)
	default:
		for _, d := range out.Drift {
			Failure(w, "CRITICAL: %s", d.Reference)
			Printf(w, "      Locked: %s\n", Dim(d.LockedHash))
			Printf(w, "      Live:   %s\n", Dim(d.LiveHash))
		}
	}
	Println(w)

	Printf(w, "  %s\n", Bold("Secret Exposure"))
	if len(out.Violations) == 0 {
		Success(w, "No secret violations found.")
	} else {
		for _, v := range out.Violations {
			Failure(w, "Step %q: %s — %s", v.StepName, v.Secret, v.Reason)
		}
	}
	Println(w)

	if len(out.Skipped) > 0 {
		Printf(w, "  %s\n", Bold("Not checked"))
		for _, s := range out.Skipped {
			Warning(w, "%s", s)
		}
		Println(w)
	}

	switch {
	case issues > 0:
		Printf(w, "  Result: %s (%d issue(s))\n\n", Red(Bold("FAIL")), issues)
	case len(out.Skipped) > 0:
		// Never PASS on an audit that did not complete: a clean report the
		// reader cannot distinguish from an unchecked one is the failure
		// mode this command exists to avoid.
		Printf(w, "  Result: %s (%d check(s) not completed)\n\n", Bold("INCOMPLETE"), len(out.Skipped))
	default:
		Printf(w, "  Result: %s (%d baseline entries compared)\n\n", green(Bold("PASS")), out.LockedEntries)
	}
}

// Selection reports dependencies the project declares that the
// baseline never recorded, and recorded entries the project dropped.
func Selection(w *os.File, changes []selection.Change) {
	Printf(w, "\n  %s\n\n", Red(Bold("DEPENDENCIES OUTSIDE THE REVIEWED BASELINE")))
	for _, c := range changes {
		switch c.Kind {
		case "added", "uncovered", "altered", "moved", "unclear":
			what := map[string]string{"altered": "another file than published", "moved": "another registry than recorded", "unclear": "not clear which package it is"}[c.Kind]
			Failure(w, "%s: %s (%s)", cmp.Or(what, "not in the baseline"), c.Reference, c.Ecosystem)
			if c.Reason != "" {
				Printf(w, "      Reason: %s\n", Dim(c.Reason))
			}
			if c.Where != "" {
				Printf(w, "      Declared in: %s\n", Dim(c.Where))
			}
		default:
			Warning(w, "no longer declared: %s (%s)", c.Reference, c.Ecosystem)
		}
	}
	Printf(w, "\n  %s\n\n", Dim("Review the change, then record it deliberately with 'scg update'."))
}

func Recorded(w io.Writer, workflows []*parser.WorkflowFile, resolved map[lookup.Ref]*resolver.Resolution, lockfilePath string) {
	Printf(w, "\n  Resolving digests:\n")
	for _, u := range slices.SortedFunc(maps.Keys(resolved), lookup.Compare) {
		res := resolved[u]
		Success(w, "%-40s %s", u.Reference, Dim(res.Algorithm+":"+shortDigest(res)))
	}

	Notices(w, drift.Notices(slices.SortedFunc(maps.Keys(resolved), lookup.Compare), func(u lookup.Ref) *resolver.Resolution { return resolved[u] }))

	Printf(w, "\n  Written: %s (%d entries, signed)\n", Bold(lockfilePath), len(resolved))

	// What the baseline does not cover is part of the baseline's meaning.
	NotCovered(w, workflows)
	if note := pythonCoverageNote(workflows); note != "" {
		Printf(w, "%s", note)
	}
	Println(w)
}

// Notices lists what is unusual about how dependencies were published.
func Notices(w io.Writer, notices []drift.Notice) {
	if len(notices) == 0 {
		return
	}
	Printf(w, "\n  Worth a look (%d); this does not fail a check:\n", len(notices))
	for _, n := range notices {
		Warning(w, "%-40s %s", n.Reference, Dim(printable(n.Detail)+rules.Of(n.Source)))
	}
}

// Accepted lists what a policy would have refused or asked about, if nobody had
// recorded an exception.
func Accepted(w io.Writer, accepted []drift.Notice) {
	if len(accepted) == 0 {
		return
	}
	Printf(w, "\n  Accepted by an exception (%d):\n", len(accepted))
	for _, n := range accepted {
		why := rules.Accepted(policy.Reason{Accepted: n.Accepted, AcceptedBy: n.AcceptedBy})
		Printf(w, "    %-40s %s\n", printable(n.Reference), Dim(printable(n.Kind+", "+why)+rules.Of(n.Source)))
	}
}

// Refused lists what the policies block.
func Refused(w io.Writer, refused []drift.Notice) {
	Printf(w, "\n  %s\n\n", Red(Bold("REFUSED BY THE POLICY")))
	for _, n := range refused {
		Failure(w, "%s: %s%s", printable(n.Reference), printable(n.Kind), rules.Of(n.Source))
		Printf(w, "      %s\n", Dim(printable(n.Detail)))
	}
	Printf(w, "\n  %s\n\n", Dim("Choose another version, or have an exception with a reason recorded in the policy that refuses it."))
}

// Advice says what follows from the answers about packages before an install.
func Advice(w io.Writer, answers []advise.Answer) {
	for _, a := range answers {
		switch a.Action {
		case policy.Allow:
			Success(w, "%s", a.Reference)
		case policy.Ask:
			Warning(w, "%s", printable(a.Reference))
		default:
			Failure(w, "%s", a.Reference)
		}
		if a.Unchecked != "" {
			Printf(w, "      not checked: %s\n", printable(a.Unchecked))
		}
		for _, r := range a.Reasons {
			switch {
			case r.Accepted != "":
				Printf(w, "      %s\n", Dim(printable(r.Rule+": "+r.Detail+" ("+rules.Accepted(r.Reason)+")")+rules.Of(r.Source)))
			case r.Action != policy.Allow:
				Printf(w, "      %s: %s%s\n", r.Rule, printable(r.Detail), rules.Of(r.Source))
			}
		}
	}
}

// printable keeps names chosen by a publisher from writing to the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// NotCovered lists the dependencies nothing is checked for.
func NotCovered(w io.Writer, workflows []*parser.WorkflowFile) {
	var unsupported []parser.UnsupportedRef
	for _, wf := range workflows {
		unsupported = append(unsupported, wf.Unsupported...)
	}
	if len(unsupported) == 0 {
		return
	}
	Printf(w, "\n  Not covered (%d), so never checked:\n", len(unsupported))
	for _, u := range unsupported {
		Warning(w, "%-40s %s", u.Raw, Dim(u.Reason))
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

func Scope(w io.Writer, stepName string, tool *parser.ToolRef, profile *api.ProfileResponse, violations []scope.Match, sanitized bool) {
	Printf(w, "\n  Step: %s\n", Bold(stepName))
	Printf(w, "  Tool: %s\n", cyan(tool.Reference))
	Printf(w, "  Risk: tier %d\n", profile.RiskTier)

	if len(violations) == 0 {
		Success(w, "No forbidden secrets exposed")
		Println(w)
		return
	}

	Failure(w, "%d secret violation(s) found", len(violations))
	Println(w)
	for _, v := range violations {
		Printf(w, "    %s %s\n", Red("EXPOSED:"), Bold(v.Secret))
		Printf(w, "      Pattern: %s\n", Dim(v.Pattern))
		Printf(w, "      Reason:  %s\n\n", v.Reason)
	}
	if sanitized {
		Printf(w, "    %s\n", Dim("--sanitize cleared these variables inside scg only."))
		Printf(w, "    %s\n\n", Dim("The next command is a separate process and still sees them; stop the job on this exit status instead."))
	}
	Printf(w, "    %s\n\n", Dim("Restrict these credentials in the step that runs the tool; scg reports exposure, it does not isolate it."))
}

// shortDigest is the beginning of a digest; that of an image names its algorithm itself.
func shortDigest(res *resolver.Resolution) string {
	hash := strings.TrimPrefix(res.Hash, res.Algorithm+":")
	return hash[:min(len(hash), 16)]
}
