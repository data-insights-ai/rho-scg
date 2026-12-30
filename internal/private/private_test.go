package private

import (
	"context"
	"errors"
	"fmt"
	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/resolver"
	"io"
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
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
)

const packument = `{"name":"@acme/ui","dist-tags":{"latest":"1.0.0"},"versions":{
"1.0.0":{"dist":{"integrity":"sha512-YWJj","tarball":"https://npm.acme.example/ui.tgz"}},
"1.1.0":{"dist":{"shasum":"00","tarball":"https://npm.acme.example/ui.tgz"}},
"9.9.9":{"dist":{"integrity":"sha512-YWJj","tarball":"https://registry.npmjs.org/@acme/ui/-/ui-9.9.9.tgz"}}}}`

// repository declares @acme/* at registry; npmrc is the user's.
func repository(t *testing.T, registry, npmrc string) *Registries {
	t.Helper()
	dir, home := t.TempDir(), t.TempDir()
	text := "version: 1\nprivate: [{package: 'npm:@acme/*', registry: '" + registry + "'}, {package: 'pypi:acme-*'}]"
	if err := os.WriteFile(filepath.Join(dir, policy.FileName), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("npm_config_userconfig", "")
	if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte(npmrc), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Find(dir)
	if err != nil {
		t.Fatal(err)
	}
	return New(rules, dir)
}

func host(srv *httptest.Server) string { return strings.TrimPrefix(srv.URL, "http:") }

func TestResolve(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer s3cret" || r.URL.EscapedPath() != "/npm/@acme%2Fui" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(packument))
	}))
	defer srv.Close()
	t.Setenv("ACME_TOKEN", "s3cret")
	r := repository(t, srv.URL+"/npm", "; mine\n"+host(srv)+"/npm/:_authToken = \"${ACME_TOKEN}\"\n")

	res, err := r.Resolve(t.Context(), "npm", "@acme/ui@1.0.0")
	if err != nil || res.Hash != "sha512-YWJj" || res.Source != "private:"+srv.URL+"/npm/" {
		t.Fatalf("%+v, %v", res, err)
	}
	if v, err := r.Newest(t.Context(), "@acme/ui", "latest"); err != nil || v != "1.0.0" {
		t.Errorf("newest: %q, %v", v, err)
	}
	for ref, want := range map[string]error{
		"@acme/ui@2.0.0": ErrNotFound, "@acme/ui@1.1.0": ErrNoDigest,
		"@acme/ui@9.9.9": ErrNotFound, // the registry passes on what npmjs has
	} {
		if _, err := r.Resolve(t.Context(), "npm", ref); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", ref, err, want)
		}
	}
	if _, err := r.Resolve(t.Context(), "npm", "@acme/ui@1.0.0"); err != nil {
		t.Error(err)
	}
	if n := requests.Load(); n != 5 { // one for each version and tag that was not announced
		t.Errorf("%d requests for one package", n)
	}
	for _, ref := range []string{"@acme/../x@1.0.0", "@acme/a?b@1.0.0", "@acme/a/b@1.0.0"} {
		if _, err := r.Resolve(t.Context(), "npm", ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", ref, err)
		}
	}
	if n := requests.Load(); n != 5 {
		t.Errorf("a name that is none was asked for")
	}
	var op *fault.Operational
	if _, err := r.Resolve(t.Context(), "pypi", "acme-lib@1.0"); !errors.As(err, &op) {
		t.Errorf("an index scg does not read: %v", err)
	}
}

// The address stands in a file that whoever opens a pull request can change.
func TestCredentialsGoOnlyWhereTheUserHasThem(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	h := host(srv)
	for name, tt := range map[string]struct{ npmrc, want string }{
		"for this address":          {h + "/npm/:_authToken=t", "Bearer t"},
		"without the last slash":    {h + "/npm:_authToken=t", "Bearer t"},
		"as user and password":      {h + "/npm/:username=u\n" + h + "/npm/:_password=cHc=", "Basic dTpwdw=="},
		"as npm login once wrote":   {h + "/npm/:_auth=dTpwdw==", "Basic dTpwdw=="},
		"for the host alone":        {h + "/:_authToken=t", ""},
		"for another path":          {h + "/npm2/:_authToken=t", ""},
		"for a path below":          {h + "/npm/x/:_authToken=t", ""},
		"for another host":          {"registry=" + srv.URL + "\n//npm.acme.example/npm/:_authToken=t", ""},
		"for any registry, as once": {"registry=" + srv.URL + "\n_authToken=t", ""},
		"commented out":             {"registry=" + srv.URL + "\n#" + h + "/npm/:_authToken=t", ""},
	} {
		got.Store("nobody asked")
		_, err := repository(t, srv.URL+"/npm/", tt.npmrc).Resolve(t.Context(), "npm", "@acme/ui@1.0.0")
		if got.Load() != tt.want {
			t.Errorf("%s: sent %q, want %q", name, got.Load(), tt.want)
		}
		if err == nil || tt.want == "" && !strings.Contains(err.Error(), "has none for exactly "+h+"/npm/") {
			t.Errorf("%s: %v", name, err)
		}
	}

	r := repository(t, srv.URL, h+"/:_authToken=${SCG_TEST_NOT_SET}")
	if _, err := r.Resolve(t.Context(), "npm", "@acme/ui@1.0.0"); err == nil || !strings.Contains(err.Error(), "SCG_TEST_NOT_SET") {
		t.Errorf("a variable without a value: %v", err)
	}

	r = repository(t, srv.URL, "")
	t.Setenv("npm_config_"+h+"/:_authToken", "t")
	if _, err := r.Resolve(t.Context(), "npm", "@acme/ui@1.0.0"); err == nil || got.Load() != "Bearer t" {
		t.Errorf("from the environment: %v, sent %q", err, got.Load())
	}
}

// Settings in the repository are not the user's, also behind a link.
func TestSettingsInTheRepositoryAreNotRead(t *testing.T) {
	dir := t.TempDir()
	inside := filepath.Join(dir, ".npmrc")
	if err := os.WriteFile(inside, []byte("//npm.acme.example/:_authToken=t"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "npmrc")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{inside, link} {
		t.Setenv("NPM_CONFIG_USERCONFIG", path)
		s, err := userSettings(dir)
		if err != nil || s.names("npm.acme.example") || s.note == "" {
			t.Errorf("%s: %+v, %v", path, s, err)
		}
		if s, err := userSettings(t.TempDir()); err != nil || !s.names("npm.acme.example") {
			t.Errorf("%s, from another repository: %+v, %v", path, s, err)
		}
	}
}

func TestAnswersAreUntrusted(t *testing.T) {
	var leaked atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer elsewhere.Close()
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"a redirect": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, elsewhere.URL, http.StatusFound) }, "redirect"},
		"too large": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `{"x":"`)
			chunk := []byte(strings.Repeat("a", 1<<20))
			for range 20 {
				_, _ = w.Write(chunk)
			}
		}, "more than 16 MB"},
		"no JSON":     {func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "<html>s3cret") }, "not what an npm registry answers"},
		"a failure":   {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }, "answers 502"},
		"not allowed": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, "refuses"},
	} {
		srv := httptest.NewServer(tt.answer)
		_, err := repository(t, srv.URL, host(srv)+"/:_authToken=s3cret").Resolve(t.Context(), "npm", "@acme/ui@1.0.0")
		var op *fault.Operational
		if err == nil || !strings.Contains(err.Error(), tt.want) || !errors.As(err, &op) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", name, err)
		}
		srv.Close()
	}
	if leaked.Load() {
		t.Error("the redirect was followed")
	}
}

// Without a word of the user the address in the repository leads to public hosts
// only.
func TestNotPublicAddressesNeedTheUser(t *testing.T) {
	var asked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Store(true) }))
	defer srv.Close()
	_, err := repository(t, srv.URL, "//npm.acme.example/:_authToken=t").Resolve(t.Context(), "npm", "@acme/ui@1.0.0")
	if err == nil || !strings.Contains(err.Error(), "not a public address") || asked.Load() {
		t.Errorf("%v, asked %v", err, asked.Load())
	}
	for address, public := range map[string]bool{
		"93.184.216.34:443": true, "[2606:4700::1]:443": true,
		"127.0.0.1:443": false, "10.1.2.3:443": false, "172.16.0.1:443": false, "192.168.1.1:443": false, "169.254.169.254:80": false, "100.100.100.200:80": false,
		"0.0.0.0:443": false, "[::1]:443": false, "[fe80::1%en0]:443": false, "[fd00:ec2::254]:80": false, "[::ffff:10.0.0.1]:443": false, "[64:ff9b::a9fe:a9fe]:80": false,
		"224.0.0.1:443": false, "255.255.255.255:1": false,
	} {
		if err := onlyPublic("tcp", address, nil); (err == nil) != public {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// A changed address takes effect only once somebody recorded the packages anew.
func TestRemember_NobodyIsAskedAboutAMovedPackage(t *testing.T) {
	var asked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Store(true) }))
	defer srv.Close()
	r := repository(t, srv.URL, host(srv)+"/:_authToken=t")
	r.Remember(testutil.Lockfile(
		manifest.ToolEntry{Ecosystem: "npm", Reference: "@acme/ui@1.0.0", Hash: "h", Source: "private:https://npm.acme.example/"},
		manifest.ToolEntry{Ecosystem: "npm", Reference: "@acme/old@1.0.0", Hash: "h", Source: "platform:npm"},
		manifest.ToolEntry{Ecosystem: "npm", Reference: "undeclared@1.0.0", Hash: "h", Source: "private:" + srv.URL + "/"},
		manifest.ToolEntry{Ecosystem: "npm", Reference: "gone@1.0.0", Hash: "h", Source: "private:" + srv.URL + "/"},
		manifest.ToolEntry{Ecosystem: "npm", Reference: "public@1.0.0", Hash: "h", Source: "platform:npm"},
	))
	for _, ref := range []string{"@acme/ui@1.0.0", "@acme/old@1.0.0", "undeclared@1.0.0"} {
		if _, err := r.Resolve(t.Context(), "npm", ref); err == nil || !strings.Contains(err.Error(), "nobody was asked") || !r.Has("npm", ref) {
			t.Errorf("%s: %v", ref, err)
		}
	}
	if asked.Load() || r.Has("npm", "public@1.0.0") {
		t.Error("somebody was asked, or a public package is held for a private one")
	}
	changes := r.Changes([]selection.Change{{Kind: "removed", Ecosystem: "npm", Reference: "gone@1.0.0"}, {Kind: "added", Ecosystem: "npm", Reference: "@acme/new@1.0.0"}})
	if len(changes) != 5 || changes[1].Reason == "" || changes[2].Kind != "moved" {
		t.Errorf("%+v", changes)
	}
}

// A public package from an odd address is no private one from the public registry.
func TestForeign(t *testing.T) {
	r := repository(t, "https://npm.acme.example/", "")
	npm := func(name, host string) parser.UnsupportedRef {
		return parser.UnsupportedRef{Ecosystem: "npm", Name: name, Host: host}
	}
	if err := r.Exclude(t.Context(), []*parser.WorkflowFile{{Unsupported: []parser.UnsupportedRef{
		npm("left-pad", "registry.npmjs.org"),
		npm("@other/ui", "registry.npmjs.org"),
		npm("@acme/ui", "npm.acme.example"),
	}}, {Unclear: []parser.UnclearEntry{{Raw: "x", Name: "string-width", Installed: "string-width-cjs"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Foreign(); err != nil {
		t.Error(err)
	}
	if err := r.Exclude(t.Context(), []*parser.WorkflowFile{{Unsupported: []parser.UnsupportedRef{
		npm("@acme/ui", "registry.npmjs.org:80"),
		npm("@acme/b", "registry.yarnpkg.com"),
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Foreign(); err == nil || !strings.Contains(err.Error(), "@acme/ui") || !strings.Contains(err.Error(), "@acme/b") {
		t.Error(err)
	}
	for _, e := range []parser.UnclearEntry{{Raw: "x"}, {Raw: "x", Name: "left-pad", Installed: "@acme/ui"}, {Raw: "x", Name: "@acme/ui", Installed: "ui"}} {
		if !r.Refuses(e) || New(policy.Policy{}, t.TempDir()).Refuses(e) {
			t.Errorf("%+v", e)
		}
	}
}

// An answer can be large, and there can be many: only what is asked for stays, and it
// is asked for once.
func TestAnswersAreNotKept(t *testing.T) {
	var answer strings.Builder
	answer.WriteString(`{"dist-tags":{"latest":"1.0.0","next":"2.0.0"},"versions":{"1.0.0":{"dist":{"integrity":"sha512-YWJj"}},"1.0.0-a":{"dist":{"integrity":"sha512-YWJj"}}`)
	for i := range 100_000 {
		_, _ = fmt.Fprintf(&answer, `,"3.0.%d":{"dist":{"integrity":"a"}}`, i)
	}
	answer.WriteString(`}}`)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, answer.String())
	}))
	defer srv.Close()
	r := repository(t, srv.URL, host(srv)+"/:_authToken=t")
	if err := r.Wrap(map[api.Ecosystem]resolver.Resolver{api.EcoNPM: testutil.NewMockResolver()})[api.EcoNPM].(*split).Prefetch(t.Context(), []string{"@acme/ui@1.0.0", "@acme/ui@1.0.0-a", "@acme/ui@7.0.0"}); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]error{"@acme/ui@1.0.0": nil, "@acme/ui@1.0.0-a": nil, "@acme/ui@7.0.0": ErrNotFound} {
		if _, err := r.Resolve(t.Context(), "npm", ref); !errors.Is(err, want) {
			t.Errorf("%s: %v", ref, err)
		}
	}
	kept := r.reading(srv.URL + "/@acme%2Fui").doc
	if requests.Load() != 1 || len(kept.versions) != 2 || len(kept.tags) != 0 {
		t.Errorf("%d requests, %d versions and %d tags kept", requests.Load(), len(kept.versions), len(kept.tags))
	}
	if v, err := r.Newest(t.Context(), "@acme/ui", "next"); err != nil || v != "2.0.0" {
		t.Errorf("%q, %v", v, err)
	}
	r.read.Store(maxRead - 1000)
	if _, err := r.Resolve(t.Context(), "npm", "@acme/b@1.0.0"); err == nil || !strings.Contains(err.Error(), "MB in this run") {
		t.Error(err)
	}
}

func TestReadDocument(t *testing.T) {
	wanted := map[want]bool{{version: "1.0.0"}: false, {tag: "latest"}: false}
	for answer, ok := range map[string]bool{
		`{"name":"x","dist-tags":null,"versions":null}`:                                   true,
		`{"versions":{"2.0.0":{"dist":{}},"1.0.0":{"dist":{"integrity":"a","x":[{}]}}}} `: true,
		`null`: false, `[]`: false, `{`: false, `{}{}`: false, `{"versions":[]}`: false, `{"versions":{"1.0.0":{}`: false,
		`{"versions":{"1.0.0":{},"1.0.0":{}}}`:                              false,
		`{"versions":{},"versions":{}}`:                                     false,
		`{"versions":{"1.0.0":{"dist":{"integrity":"a","integrity":"b"}}}}`: false,
		`{"dist-tags":{"latest":1}}`:                                        false,
	} {
		if _, err := readDocument(strings.NewReader(answer), wanted); (err == nil) != ok {
			t.Errorf("%s: %v", answer, err)
		}
	}
}

func TestExclude_StopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := repository(t, "https://npm.acme.example/", "").Exclude(ctx, []*parser.WorkflowFile{{Unclear: []parser.UnclearEntry{{Raw: "x"}}}})
	var op *fault.Operational
	if !errors.Is(err, context.Canceled) || !errors.As(err, &op) {
		t.Error(err)
	}
}

// A lock file of Cargo or Composer names the registry, so one that takes a package
// declared private from the public one is a finding, not a gap.
func TestForeign_CratesAndPHP(t *testing.T) {
	rules := filepath.Join(t.TempDir(), policy.FileName)
	if err := os.WriteFile(rules, []byte("version: 1\nprivate:\n  - package: cargo:acme-*\n  - package: composer:acme/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Find(filepath.Dir(rules))
	if err != nil {
		t.Fatal(err)
	}
	r := New(p, t.TempDir())
	if err := r.Exclude(t.Context(), []*parser.WorkflowFile{{Path: "Cargo.lock", Tools: []parser.ToolRef{
		{Ecosystem: "cargo", Reference: "acme_core@1.0.0"}, {Ecosystem: "cargo", Reference: "serde@1.0.0"}, {Ecosystem: "composer", Reference: "acme/ui@1.0.0"},
	}, Unsupported: []parser.UnsupportedRef{{Ecosystem: "cargo", Raw: "acme-bare 1.0.0", Public: "acme-bare"}, {Ecosystem: "cargo", Raw: "bare 1.0.0", Public: "bare"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Foreign(); err == nil || !strings.Contains(err.Error(), "acme_core") || !strings.Contains(err.Error(), "acme/ui") ||
		!strings.Contains(err.Error(), "acme-bare") || strings.Contains(err.Error(), "serde") || strings.Contains(err.Error(), "\nbare") {
		t.Error(err)
	}
}
