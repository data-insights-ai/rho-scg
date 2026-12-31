package private

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/policy"
)

var (
	digestA = "sha256:" + strings.Repeat("a", 64)
	digestB = "sha256:" + strings.Repeat("b", 64)
)

// images declares the images of a registry; config is what Docker wrote for the user.
func images(t *testing.T, srv *httptest.Server, config string) (*Registries, string) {
	t.Helper()
	dir, home, at := t.TempDir(), t.TempDir(), strings.TrimPrefix(srv.URL, "http://")
	text := "version: 1\nprivate: [{package: 'docker:" + at + "/*', registry: '" + srv.URL + "'}]"
	testutil.Home(t, home)
	t.Setenv("DOCKER_CONFIG", "")
	for name, content := range map[string]string{filepath.Join(dir, policy.FileName): text, filepath.Join(home, ".docker", "config.json"): strings.ReplaceAll(config, "HOST", at)} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := policy.Find(dir)
	if err != nil {
		t.Fatal(err)
	}
	return New(rules, dir), at
}

func basic(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestImages(t *testing.T) {
	var asked atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if r.Header.Get("Authorization") == "Basic "+basic("me:s3cret") && r.URL.Query().Get("scope") == "repository:team/app:pull" && r.URL.Query().Get("service") == "acme" {
				_, _ = w.Write([]byte(`{"token":"t0ken"}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		asked.Add(1)
		if r.Method != http.MethodHead || !strings.Contains(r.Header.Get("Accept"), "image.index") {
			t.Errorf("%s with %v", r.Method, r.Header)
		}
		if r.Header.Get("Authorization") != "Bearer t0ken" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="acme",scope="repository:x:push"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/team/app/manifests/1.2", "/v2/team/app/manifests/latest", "/v2/team/app/manifests/" + digestA, "/v2/team/app/manifests/" + digestB:
			w.Header().Set("Docker-Content-Digest", digestA)
		case "/v2/team/app/manifests/odd":
			w.Header().Set("Docker-Content-Digest", "x\ny")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	r, at := images(t, srv, `{"auths":{"HOST":{"auth":"`+basic("me:s3cret")+`"}}}`)
	for _, ref := range []string{at + "/team/app:1.2", at + "/team/app", "docker://" + at + "/team/app:1.2", at + "/team/app:1.2@" + digestA, at + "/team/app:1.2"} {
		got, err := r.Resolve(t.Context(), "docker", ref)
		if err != nil || got.Hash != digestA || got.Algorithm != "sha256" || got.Source != selection.PrivateSource+srv.URL+"/" {
			t.Errorf("%s: %+v, %v", ref, got, err)
		}
	}
	if n := asked.Load(); n != 8 { // each of the four is refused once, and the fifth known
		t.Errorf("%d requests", n)
	}
	for ref, want := range map[string]string{
		"/team/app:9":              "does not have",
		"/team/app:odd":            "which digest",
		"/team/app@" + digestB:     "another image",
		"/other/app:1":             "refuses",
		"/team/../app:1":           "no image",
		"/team/app@sha512:" + "00": "no image",
		"/team/app:1?x":            "no image",
	} {
		_, err := r.Resolve(t.Context(), "docker", at+ref)
		if err == nil || !strings.Contains(err.Error(), want) || errors.Is(err, ErrNotFound) != (want == "does not have") || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "t0ken") {
			t.Errorf("%s: %v, want %q", ref, err, want)
		}
		if _, operational := errors.AsType[*fault.Operational](err); operational == (want == "does not have") {
			t.Errorf("%s counts as a finding: %v", ref, err)
		}
	}
}

// Without credentials that scg can use it says why; another registry gets none.
func TestImages_Credentials(t *testing.T) {
	var sent atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Store(r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") == "Basic "+basic("me:s3cret") {
			w.Header().Set("Docker-Content-Digest", digestA)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	other := `"registry.acme.example":{"auth":"` + basic("me:s3cret") + `"}`
	for name, tt := range map[string]struct{ config, want string }{
		"by name and password": {`{"auths":{"HOST":{"auth":"` + basic("me:s3cret") + `"}}}`, ""},
		"in another program":   {`{"auths":{"HOST":{}},"credsStore":"osxkeychain"}`, "another program"},
		"a helper of its own":  {`{"credHelpers":{"HOST":"gcloud"}}`, "another program"},
		"a token":              {`{"auths":{"HOST":{"auth":"` + basic("me:") + `","identitytoken":"s3cret"}}}`, "a token"},
		"broken":               {`{"auths":{"HOST":{"auth":"s3cret"}}}`, "no name and password"},
		"of another registry":  {`{"auths":{` + other + `}}`, "not a public address"},
		"no JSON":              {`s3cret`, "not what Docker writes"},
	} {
		sent.Store("")
		r, at := images(t, srv, tt.config)
		_, err := r.Resolve(t.Context(), "docker", at+"/app:1")
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "s3cret") || sent.Load() != "") {
			t.Errorf("%s: %v; sent %q", name, err, sent.Load())
		}
	}
}

func TestImageAt(t *testing.T) {
	for ref, want := range map[string]string{
		"acme/app":                         "docker.io acme/app latest",
		"tool:2":                           "docker.io library/tool 2",
		"docker.io/acme/app:1":             "docker.io acme/app 1",
		"index.docker.io/acme/app:1":       "docker.io acme/app 1",
		"R.example:5000/a/b/c:1":           "r.example:5000 a/b/c 1",
		"r.example:443/a:1":                "r.example a 1",
		"registry.hub.docker.com/acme/app": "docker.io acme/app latest",
		"localhost/a:1":                    "localhost a 1",
		"r.example/a:1@" + digestA:         "r.example a " + digestA,
		"r.example/A:1":                    "",
		"r.example/a/:1":                   "",
		"r.example/a:":                     "",
	} {
		host, name, version, ok := imageAt(ref)
		if got := strings.TrimSpace(host + " " + name + " " + version); ok != (want != "") || ok && got != want {
			t.Errorf("%s: %q, %v", ref, got, ok)
		}
	}
}
