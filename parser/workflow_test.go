package parser

import (
	"slices"
	"testing"
)

func TestWorkflowParser_Supports(t *testing.T) {
	p := NewWorkflowParser()

	tests := []struct {
		path string
		want bool
	}{
		{".github/workflows/ci.yml", true},
		{".github/workflows/deploy.yaml", true},
		{".github/workflows/test.YML", false}, // case sensitive
		{"Dockerfile", false},
		{"requirements.txt", false},
		{".github/actions/local/action.yml", false}, // not in workflows
	}

	for _, tt := range tests {
		if got := p.Supports(tt.path); got != tt.want {
			t.Errorf("Supports(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestWorkflowParser_Parse(t *testing.T) {
	content := []byte(`name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: checkout
        uses: actions/checkout@v4
      - name: test
        run: go test ./...
      - name: trivy
        uses: aquasecurity/trivy-action@v1
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
`)

	p := NewWorkflowParser()
	wf, err := p.Parse(".github/workflows/ci.yml", content)
	if err != nil {
		t.Fatal(err)
	}

	if wf.Type != "github_actions" {
		t.Errorf("type = %q, want github_actions", wf.Type)
	}

	if len(wf.Tools) != 2 {
		t.Fatalf("tools count = %d, want 2", len(wf.Tools))
	}

	// Verify checkout ref.
	found := false
	for _, tool := range wf.Tools {
		if tool.Reference == "actions/checkout@v4" {
			found = true
			if tool.Owner != "actions" {
				t.Errorf("owner = %q, want actions", tool.Owner)
			}
			if tool.Name != "checkout" {
				t.Errorf("name = %q, want checkout", tool.Name)
			}
		}
	}
	if !found {
		t.Error("actions/checkout@v4 not found in tools")
	}

	// Verify secrets.
	if len(wf.Secrets) != 1 {
		t.Fatalf("secrets count = %d, want 1", len(wf.Secrets))
	}
	if wf.Secrets[0].Name != "GITHUB_TOKEN" {
		t.Errorf("secret name = %q, want GITHUB_TOKEN", wf.Secrets[0].Name)
	}
}

func TestWorkflowParser_Parse_SkipsLocalActions(t *testing.T) {
	content := []byte(`name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./local-action
      - uses: docker://alpine:3.18
      - uses: actions/checkout@v4
`)

	p := NewWorkflowParser()
	wf, err := p.Parse("ci.yml", content)
	if err != nil {
		t.Fatal(err)
	}

	// Local actions skipped, docker:// and checkout parsed.
	if len(wf.Tools) != 2 {
		t.Fatalf("tools count = %d, want 2 (docker + checkout)", len(wf.Tools))
	}

	ecosystems := map[string]bool{}
	for _, tool := range wf.Tools {
		ecosystems[tool.Ecosystem] = true
	}
	if !ecosystems["docker"] {
		t.Error("expected docker ecosystem from docker:// action")
	}
	if !ecosystems["github_action"] {
		t.Error("expected github_action ecosystem from checkout")
	}
}

func TestWorkflowParser_Parse_MultipleSecrets(t *testing.T) {
	content := []byte(`name: CI
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: push
        uses: docker/build-push-action@v5
        with:
          password: ${{ secrets.DOCKER_TOKEN }}
        env:
          AWS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
`)

	p := NewWorkflowParser()
	wf, err := p.Parse("ci.yml", content)
	if err != nil {
		t.Fatal(err)
	}

	if len(wf.Secrets) != 2 {
		t.Fatalf("secrets count = %d, want 2", len(wf.Secrets))
	}

	names := map[string]bool{}
	for _, s := range wf.Secrets {
		names[s.Name] = true
	}
	if !names["DOCKER_TOKEN"] {
		t.Error("missing DOCKER_TOKEN")
	}
	if !names["AWS_SECRET_ACCESS_KEY"] {
		t.Error("missing AWS_SECRET_ACCESS_KEY")
	}
}

// What a job itself runs counts like what its steps do, in the file's order.
func TestWorkflowParser_EverythingThatRuns(t *testing.T) {
	const content = `env:
  SHARED: ${{ secrets.SHARED }}
jobs:
  zeta:
    container: node:22
    services:
      db: {image: "postgres:17", env: {PASS: "${{ secrets.DB }}"}}
      cache: {image: "${{ matrix.cache }}"}
    env:
      JOB: ${{ secrets['JOB'] }}
    steps:
      - uses: ./.github/actions/build
      - uses: actions/cache/restore@v4
      - uses: docker://ghcr.io/o/tool@sha256:abc123
      - uses: actions/checkout
      - run: echo "${{ github.ref == 'x' && secrets.TOKEN || '' }}"
      - env: {ALL: "${{ toJSON(secrets) }}"}
        run: "true"
  alpha:
    uses: org/repo/.github/workflows/release.yml@v1
    secrets: inherit
`
	wf, err := NewWorkflowParser().Parse(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"node:22", "postgres:17", "actions/cache@v4", "ghcr.io/o/tool@sha256:abc123", "org/repo@v1"}
	if got := referencesOf(wf); !slices.Equal(got, want) {
		t.Errorf("tools = %q, want %q", got, want)
	}
	if got := rawOf(wf); !slices.Equal(got, []string{"${{ matrix.cache }}", "actions/checkout"}) {
		t.Errorf("not covered = %q", got)
	}
	if !slices.Equal(wf.Local, []string{"./.github/actions/build"}) {
		t.Errorf("local = %q", wf.Local)
	}
	secrets := map[string][]string{}
	for _, s := range wf.Secrets {
		secrets[s.StepName] = append(secrets[s.StepName], s.JobName+":"+s.Name)
	}
	for step, want := range map[string][]string{
		"zeta-step-5": {"zeta:JOB", "zeta:SHARED", "zeta:TOKEN"},
		"zeta-step-6": {"zeta:*", "zeta:JOB", "zeta:SHARED"},
		"(job)":       {"zeta:DB", "zeta:JOB", "alpha:*"},
	} {
		if !slices.Equal(secrets[step], want) {
			t.Errorf("secrets of %s = %q, want %q", step, secrets[step], want)
		}
	}
}

func TestWorkflowParser_ParseAction(t *testing.T) {
	wf, err := NewWorkflowParser().ParseAction("action.yml", []byte("runs:\n  using: composite\n  steps:\n    - uses: actions/setup-node@v4\n    - uses: ./other\n"))
	if err != nil || !slices.Equal(referencesOf(wf), []string{"actions/setup-node@v4"}) || len(wf.Local) != 1 {
		t.Fatalf("composite: %+v, %v", wf, err)
	}
	wf, err = NewWorkflowParser().ParseAction("action.yml", []byte("runs: {using: docker, image: 'docker://alpine:3.20'}"))
	if err != nil || !slices.Equal(referencesOf(wf), []string{"alpine:3.20"}) {
		t.Fatalf("docker: %+v, %v", wf, err)
	}
	wf, err = NewWorkflowParser().ParseAction("action.yml", []byte("runs: {using: docker, image: Dockerfile}"))
	if err != nil || wf.Dockerfile != "Dockerfile" {
		t.Fatalf("own Dockerfile: %+v, %v", wf, err)
	}
}
