package scope

import (
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
)

func TestCompileForbidden(t *testing.T) {
	good, err := compileForbidden([]api.ForbiddenSpec{
		{Pattern: `^AWS_`, Reason: "no cloud creds"},
		{Pattern: `_TOKEN$`, Reason: "no tokens"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(good) != 2 {
		t.Fatalf("compiled %d patterns, want 2", len(good))
	}

	// Order must be preserved so a match can be attributed to the right rule.
	if !good[0].MatchString("AWS_SECRET_ACCESS_KEY") || good[0].MatchString("NPM_TOKEN") {
		t.Error("compiled patterns are out of order")
	}

	if _, err := compileForbidden([]api.ForbiddenSpec{{Pattern: "([unclosed"}}); err == nil {
		t.Fatal("an invalid profile pattern must be a hard error, not a silent skip")
	}
}

func TestExtractBaseRef(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"actions/checkout@v4", "actions/checkout"},
		{"aquasecurity/trivy-action@v1", "aquasecurity/trivy-action"},
		{"docker/build-push-action@v5", "docker/build-push-action"},
		{"some-tool", "some-tool"},
		{"owner/repo@sha256:abc123", "owner/repo"},
	}

	for _, tt := range tests {
		got := BaseRef(tt.input)
		if got != tt.want {
			t.Errorf("extractBaseRef(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
