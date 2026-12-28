package rules

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/platform"
)

// The organization's policy is text from outside like the repository's.
func TestRead_RefusesAnExpensivePolicyOfTheOrganization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.PolicyResponse{Text: "version: 1\nrules: {" + strings.Repeat("a,", 900) + "a}"})
	}))
	defer srv.Close()
	set, err := Read(t.Context(), platform.NewClient(srv.URL, "scg_test"), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "occurs twice") || len(set) != 0 {
		t.Errorf("%v, %+v", err, set)
	}
}
