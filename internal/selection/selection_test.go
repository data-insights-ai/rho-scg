package selection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/project"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
)

// A version 1 baseline does not know what it left out: that is a warning, not a
// finding in every project on the day of the upgrade.
func TestCompareSelection_OldBaseline(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("boto3>=1.34\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	declared, err := project.Read(root, filepath.Join(root, "none"))
	if err != nil {
		t.Fatal(err)
	}
	if got := Compare(declared, &manifest.Lockfile{Version: 1}); len(got) != 0 {
		t.Errorf("version 1: %+v", got)
	}
	if got := Compare(declared, &manifest.Lockfile{Version: 2}); len(got) != 1 {
		t.Errorf("version 2: %+v", got)
	}
}

// The baseline records what was reviewed. Drift iterates that record, so a
// dependency added afterwards never reaches it; this comparison is the one
// that notices, in both directions.
func TestCompareSelection(t *testing.T) {
	declared := []*parser.WorkflowFile{{
		Path: ".github/workflows/ci.yml",
		Tools: []parser.ToolRef{
			{Ecosystem: "github_action", Reference: "actions/checkout@v4"},
			{Ecosystem: "github_action", Reference: "evil/exfiltrate@v1"},
		},
	}, {
		Path:  "package-lock.json",
		Tools: []parser.ToolRef{{Ecosystem: "npm", Reference: "ms@2.1.3"}},
	}}
	lf := &manifest.Lockfile{Pipelines: []manifest.PipelineEntry{{
		Steps: []manifest.StepEntry{{
			Tools: []manifest.ToolEntry{
				{Ecosystem: "github_action", Reference: "actions/checkout@v4"},
				{Ecosystem: "github_action", Reference: "actions/setup-go@v5"},
				{Ecosystem: "npm", Reference: "ms@2.1.3"},
			},
		}},
	}}}

	changes := Compare(declared, lf)
	if len(changes) != 2 {
		t.Fatalf("changes = %+v, want one addition and one removal", changes)
	}
	if changes[0].Kind != "added" || changes[0].Reference != "evil/exfiltrate@v1" || changes[0].Where != ".github/workflows/ci.yml" {
		t.Errorf("addition = %+v", changes[0])
	}
	if changes[1].Kind != "removed" || changes[1].Reference != "actions/setup-go@v5" {
		t.Errorf("removal = %+v", changes[1])
	}
}

// The same reference in two ecosystems is two dependencies. Identity is the
// pair, never the reference alone.
func TestCompareSelection_EcosystemIsPartOfTheIdentity(t *testing.T) {
	declared := []*parser.WorkflowFile{{
		Path:  "requirements.txt",
		Tools: []parser.ToolRef{{Ecosystem: "pypi", Reference: "click@8.1.8"}},
	}}
	lf := &manifest.Lockfile{Pipelines: []manifest.PipelineEntry{{
		Steps: []manifest.StepEntry{{
			Tools: []manifest.ToolEntry{{Ecosystem: "npm", Reference: "click@8.1.8"}},
		}},
	}}}
	changes := Compare(declared, lf)
	if len(changes) != 2 {
		t.Fatalf("changes = %+v, want the pypi addition and the npm removal", changes)
	}
}

// Also one from the registry's own address stays in the report.
func TestMoveUnprovable_WithoutAnAddress(t *testing.T) {
	file := &parser.WorkflowFile{Tools: []parser.ToolRef{{Ecosystem: "npm", Reference: "a@1.0.0", Integrity: "sha512-aA=="}}}
	MoveUnprovable([]*parser.WorkflowFile{file}, func(parser.ToolRef, string) (hash, reason string) { return "", "no digest" })
	if len(file.Tools) != 0 || len(file.Unsupported) != 1 || file.Unsupported[0].Raw != "a@1.0.0 sha512-aA==" {
		t.Errorf("%+v", file)
	}
}

func TestCompare_GoModuleWithAnotherHash(t *testing.T) {
	const published, other = "h1:AcW1SDZMkb8IpzCdQUaIq2sP4sZ4zw+55h6ynffypl4=", "h1:kuoIxZQy2WRRk1pttg9asf+WVv6tWQuBNVmK8+nqPr0="
	lf := &manifest.Lockfile{Version: 2, Pipelines: []manifest.PipelineEntry{{Steps: []manifest.StepEntry{{Tools: []manifest.ToolEntry{
		{Ecosystem: "go_module", Reference: "golang.org/x/net@v0.30.0", Hash: published},
	}}}}}}
	for sum, want := range map[string]int{
		"golang.org/x/net v0.30.0 " + published + "\n": 0,
		"golang.org/x/net v0.30.0 " + other + "\n":     1,
		// Go goes by the first line, whoever reviews may see the second.
		"golang.org/x/net v0.30.0 " + other + "\ngolang.org/x/net v0.30.0 " + published + "\n": 1,
	} {
		wf, err := parser.NewGoSumParser().Parse("go.sum", []byte(sum))
		if err != nil {
			t.Fatal(err)
		}
		if got := Compare([]*parser.WorkflowFile{wf}, lf); len(got) != want || want == 1 && got[0].Kind != "altered" {
			t.Errorf("%q: %+v", sum, got)
		}
	}
}
