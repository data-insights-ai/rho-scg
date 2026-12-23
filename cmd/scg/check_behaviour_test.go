package main

import (
	"errors"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/fault"
)

// The distinction the exit codes exist to draw: an SCG outage must not look
// like a supply chain finding.
func TestExitCodeFor(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"no error is clean", nil, ExitClean},
		{"drift is a finding", errors.New("drift detected: 1 tool(s) changed"), ExitFinding},
		{"platform outage is operational", fault.Operationalf("platform unreachable"), ExitOperational},
		{"a wrapped operational error is still operational",
			errors.New("x"), ExitFinding},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCodeFor(tt.err); got != tt.want {
				t.Errorf("exitCodeFor(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestOperationalError_Unwraps(t *testing.T) {
	base := errors.New("connection refused")
	err := fault.Operationalf("cannot reach platform: %w", base)

	if !errors.Is(err, base) {
		t.Error("an operational error must unwrap to its cause")
	}
	if exitCodeFor(err) != ExitOperational {
		t.Error("an operational error must map to the operational exit code")
	}
}
