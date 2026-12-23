package main

import (
	"context"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/login"
)

func TestRunLogin_RefusesPlainHTTPOverTheNetwork(t *testing.T) {
	t.Setenv("SCG_PLATFORM_URL", "http://scg.example.test")
	if err := runLogin(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("want https refusal, got %v", err)
	}
	if err := runLogin(context.Background(), []string{"--bogus"}); err == nil {
		t.Fatal("unknown flag must fail")
	}
	for base, ok := range map[string]bool{"https://scg.example.test": true, "http://localhost:8080": true, "http://127.0.0.1:1": true, "http://scg.example.test": false, "ftp://x": false, "::bad": false} {
		if got := login.Secure(base); got != ok {
			t.Errorf("secureBaseURL(%q) = %v", base, got)
		}
	}
}
