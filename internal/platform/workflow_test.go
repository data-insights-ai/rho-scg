package platform

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// gitHub gives tokens to those with the run's own secret.
func gitHub(t *testing.T, status int) (asked *int, audience *string) {
	t.Helper()
	asked, audience = new(int), new(string)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked++
		*audience = r.URL.Query().Get("audience")
		if r.Header.Get("Authorization") != "Bearer run-secret" || r.URL.Query().Get("api-version") != "2.0" {
			status = http.StatusUnauthorized
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"count":1,"value":"head.claims.signature"}`))
	}))
	t.Cleanup(s.Close)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", s.URL+"?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "run-secret")
	return asked, audience
}

func TestWorkflow_ProvesItselfWithoutAKey(t *testing.T) {
	asked, audience := gitHub(t, http.StatusOK)
	var headers http.Header
	status := http.StatusOK
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = r.Header.Clone()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"version":"1.0.0"}`))
	}))
	defer s.Close()

	c := NewClient(s.URL, "")
	c.ActFor(GitHubWorkflow("org-1"))
	for range 2 {
		if _, err := c.Newest(t.Context(), "npm", "left-pad"); err != nil {
			t.Fatal(err)
		}
	}
	if !c.IsConfigured() || headers.Get("Authorization") != "Bearer head.claims.signature" || headers.Get("SCG-Organization") != "org-1" {
		t.Errorf("sent %v", headers)
	}
	if *asked != 1 || *audience != s.URL {
		t.Errorf("asked GitHub %d times, for %q", *asked, *audience)
	}
	status = http.StatusUnauthorized
	if _, err := c.Newest(t.Context(), "npm", "left-pad"); !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "allow this repository") {
		t.Errorf("refused: %v", err)
	}

	withKey := NewClient(s.URL, "scg_key")
	withKey.ActFor(GitHubWorkflow("org-1"))
	_, _ = withKey.Newest(t.Context(), "npm", "left-pad")
	if headers.Get("Authorization") != "Bearer scg_key" || headers.Get("SCG-Organization") != "" {
		t.Errorf("a key goes first, sent %v", headers)
	}
}

func TestWorkflow_NoTokenIsNoFinding(t *testing.T) {
	gitHub(t, http.StatusInternalServerError)
	c := NewClient("http://127.0.0.1:1", "")
	c.MaxRetries = 0
	c.ActFor(GitHubWorkflow("org-1"))
	if _, err := c.Newest(t.Context(), "npm", "left-pad"); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "run-secret") {
		t.Errorf("GitHub down: %v", err)
	}
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://example.com/token")
	c.ActFor(GitHubWorkflow("org-1"))
	if _, err := c.Newest(t.Context(), "npm", "left-pad"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("the run's secret would go out unencrypted: %v", err)
	}
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	if GitHubWorkflow("org-1") != nil {
		t.Error("a job without the permission has a token")
	}
	c.ActFor(nil)
	if _, err := c.OrganizationPolicy(t.Context()); !errors.Is(err, ErrNoWorkflowToken) {
		t.Errorf("the policy of the organization is left out: %v", err)
	}
	if _, err := c.FetchProfile(t.Context(), "github_action", "actions/checkout"); !errors.Is(err, ErrNoWorkflowToken) {
		t.Errorf("the profile of the organization is left out: %v", err)
	}
}
