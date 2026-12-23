package parser

import (
	"slices"
	"testing"
)

func TestDockerfileParser_Supports(t *testing.T) {
	p := NewDockerfileParser()

	tests := []struct {
		path string
		want bool
	}{
		{"Dockerfile", true},
		{"dockerfile", true},
		{"app.Dockerfile", true},
		{"app.dockerfile", true},
		{"Dockerfile.prod", true},
		{"Dockerfile.go", true},
		{"dockerfile.prod", true},
		{"Containerfile", true},
		{".github/workflows/ci.yml", false},
		{"requirements.txt", false},
	}

	for _, tt := range tests {
		if got := p.Supports(tt.path); got != tt.want {
			t.Errorf("Supports(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestDockerfileParser_Parse(t *testing.T) {
	content := []byte(`# Build stage
FROM golang:1.22-alpine AS builder
RUN go build -o app

# Runtime stage
FROM alpine:3.19
COPY --from=builder /app /app
CMD ["/app"]
`)

	p := NewDockerfileParser()
	wf, err := p.Parse("Dockerfile", content)
	if err != nil {
		t.Fatal(err)
	}

	if wf.Type != "docker" {
		t.Errorf("type = %q, want docker", wf.Type)
	}

	if len(wf.Tools) != 2 {
		t.Fatalf("tools = %d, want 2", len(wf.Tools))
	}

	// First FROM: golang:1.22-alpine.
	if wf.Tools[0].Reference != "golang:1.22-alpine" {
		t.Errorf("tool[0].ref = %q, want golang:1.22-alpine", wf.Tools[0].Reference)
	}
	if wf.Tools[0].Version != "1.22-alpine" {
		t.Errorf("tool[0].version = %q, want 1.22-alpine", wf.Tools[0].Version)
	}

	// Second FROM: alpine:3.19.
	if wf.Tools[1].Reference != "alpine:3.19" {
		t.Errorf("tool[1].ref = %q, want alpine:3.19", wf.Tools[1].Reference)
	}

	// Check stage names.
	if len(wf.Steps) != 2 {
		t.Fatalf("steps = %d, want 2", len(wf.Steps))
	}
	if wf.Steps[0].Name != "builder" {
		t.Errorf("step[0].name = %q, want builder", wf.Steps[0].Name)
	}
	if wf.Steps[1].Name != "stage-1" {
		t.Errorf("step[1].name = %q, want stage-1", wf.Steps[1].Name)
	}
}

func TestDockerfileParser_SkipsScratch(t *testing.T) {
	content := []byte(`FROM golang:1.22 AS builder
FROM scratch
COPY --from=builder /app /app
`)

	p := NewDockerfileParser()
	wf, err := p.Parse("Dockerfile", content)
	if err != nil {
		t.Fatal(err)
	}

	if len(wf.Tools) != 1 {
		t.Fatalf("tools = %d, want 1 (scratch skipped)", len(wf.Tools))
	}
}

func TestDockerfileParser_RegistryImage(t *testing.T) {
	content := []byte(`FROM ghcr.io/aquasecurity/trivy:0.50.0
`)

	p := NewDockerfileParser()
	wf, err := p.Parse("Dockerfile", content)
	if err != nil {
		t.Fatal(err)
	}

	if len(wf.Tools) != 1 {
		t.Fatalf("tools = %d, want 1", len(wf.Tools))
	}
	if wf.Tools[0].Owner != "ghcr.io/aquasecurity" {
		t.Errorf("owner = %q", wf.Tools[0].Owner)
	}
	if wf.Tools[0].Version != "0.50.0" {
		t.Errorf("version = %q, want 0.50.0", wf.Tools[0].Version)
	}
}

func TestDockerfileParser_DigestRef(t *testing.T) {
	content := []byte(`FROM alpine@sha256:abc123def456
`)

	p := NewDockerfileParser()
	wf, err := p.Parse("Dockerfile", content)
	if err != nil {
		t.Fatal(err)
	}

	if len(wf.Tools) != 1 {
		t.Fatalf("tools = %d, want 1", len(wf.Tools))
	}
	if wf.Tools[0].Version != "sha256:abc123def456" {
		t.Errorf("version = %q, want sha256:abc123def456", wf.Tools[0].Version)
	}
}

func referencesOf(wf *WorkflowFile) []string {
	var refs []string
	for _, t := range wf.Tools {
		refs = append(refs, t.Reference)
	}
	return refs
}

func rawOf(wf *WorkflowFile) []string {
	var raw []string
	for _, u := range wf.Unsupported {
		raw = append(raw, u.Raw)
	}
	return raw
}

// Every image a build pulls is recorded or named as not covered, and nothing
// else is taken for one.
func TestDockerfileParser_EveryImageOfTheBuild(t *testing.T) {
	wf, err := NewDockerfileParser().Parse("Dockerfile", []byte(`# syntax=docker/dockerfile:1
ARG BASE=alpine VERSION="3.20"
ARG REGISTRY
FROM --platform=linux/amd64 ${BASE}:$VERSION AS Builder
ARG BASE=evil
RUN --mount=type=bind,from=busybox:1.36,target=/x cat <<EOF
FROM not/an-instruction
EOF
COPY --from=builder /a /b
COPY --chown=1:1 \
  # a comment
  --from=nginx:1.27 /a /b
COPY --from=0 /a /b
FROM ${REGISTRY}/app:1
FROM ${MISSING:-debian}:12
from builder
FROM scratch
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"docker/dockerfile:1", "alpine:3.20", "busybox:1.36", "nginx:1.27", "debian:12"}
	if got := referencesOf(wf); !slices.Equal(got, want) {
		t.Errorf("images = %q, want %q", got, want)
	}
	if got := rawOf(wf); !slices.Equal(got, []string{"${REGISTRY}/app:1"}) {
		t.Errorf("not covered = %q", got)
	}
	if len(wf.Steps) != len(wf.Tools) {
		t.Errorf("%d steps for %d images", len(wf.Steps), len(wf.Tools))
	}
}

func TestIsDockerfile(t *testing.T) {
	for content, want := range map[string]bool{
		"# hello\nARG V=1\nFROM a:$V\n":      true,
		"FROM a:1\n":                         true,
		"# syntax=evil/frontend\nanything\n": true,
		"package parser\n\n// FROM\n":        false,
		"node_modules\n*.log\n":              false,
		"":                                   false,
	} {
		if got := IsDockerfile([]byte(content)); got != want {
			t.Errorf("%q: %v", content, got)
		}
	}
}
