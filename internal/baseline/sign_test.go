package baseline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
)

// signByPlatform must refuse a signature this build cannot anchor, rather than
// storing it and deferring the failure to someone else's check.
func TestSignViaPlat_RejectsUnanchorableAlgorithm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"algorithm":"ed25519","value":"v","public_key":"p"}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()

	c := platform.NewClient(srv.URL, "")
	lf := testutil.Lockfile(manifest.ToolEntry{Ecosystem: "github_action", Reference: "x@v1", Hash: "h"})

	err := signByPlatform(context.Background(), c, lf)
	if err == nil {
		t.Fatal("a non-platform signature algorithm must be refused")
	}
	if lf.Signature != nil {
		t.Error("a refused signature must not be stored on the lockfile")
	}
}

func TestSignViaPlat_StoresPlatformSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"algorithm":"ed25519-platform","key_id":"k","value":"v","public_key":"p"}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()

	c := platform.NewClient(srv.URL, "")
	lf := testutil.Lockfile(manifest.ToolEntry{Ecosystem: "github_action", Reference: "x@v1", Hash: "h"})

	if err := signByPlatform(context.Background(), c, lf); err != nil {
		t.Fatal(err)
	}
	if lf.Signature == nil || lf.Signature.Algorithm != manifest.AlgorithmPlatform {
		t.Errorf("signature = %+v", lf.Signature)
	}
}
