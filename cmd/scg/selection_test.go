package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
)

// An identical project reports nothing.
func TestCompareSelection_UnchangedProject(t *testing.T) {
	declared := []*parser.WorkflowFile{{
		Path:  "package-lock.json",
		Tools: []parser.ToolRef{{Ecosystem: "npm", Reference: "ms@2.1.3"}},
	}}
	lf := &manifest.Lockfile{Pipelines: []manifest.PipelineEntry{{
		Steps: []manifest.StepEntry{{
			Tools: []manifest.ToolEntry{{Ecosystem: "npm", Reference: "ms@2.1.3"}},
		}},
	}}}
	if changes := selection.Compare(declared, lf); len(changes) != 0 {
		t.Fatalf("an unchanged project reported %+v", changes)
	}
}

// A dependency added after the baseline was written is a finding, even when
// every recorded entry still verifies.
func TestDoCheck_ReportsDependencyOutsideTheBaseline(t *testing.T) {
	root := t.TempDir()
	reqs := filepath.Join(root, "requirements.txt")
	if err := os.WriteFile(reqs, []byte("httpx==0.28.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockfilePath := filepath.Join(root, "scg.lock")
	workflows := filepath.Join(root, ".github", "workflows")
	if err := doInit(context.Background(), slog.New(slog.DiscardHandler), root, workflows, lockfilePath,
		testutil.NewMultiMockResolvers(), testutil.Signer(t)); err != nil {
		t.Fatal(err)
	}

	lf, err := manifest.ReadLockfile(lockfilePath)
	if err != nil {
		t.Fatal(err)
	}
	declared, err := project.Read(root, workflows)
	if err != nil {
		t.Fatal(err)
	}
	if changes := selection.Compare(declared, lf); len(changes) != 0 {
		t.Fatalf("a freshly recorded project reported %+v", changes)
	}

	// Someone adds a dependency and does not re-record the baseline.
	if err := os.WriteFile(reqs, []byte("httpx==0.28.1\nclick==8.1.8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	declared, err = project.Read(root, workflows)
	if err != nil {
		t.Fatal(err)
	}
	changes := selection.Compare(declared, lf)
	if len(changes) != 1 || changes[0].Kind != "added" || changes[0].Reference != "click@8.1.8" {
		t.Fatalf("changes = %+v, want the added dependency", changes)
	}
	if !strings.Contains(changes[0].String(), "requirements.txt") {
		t.Errorf("the finding should name the file: %s", changes[0])
	}
}
