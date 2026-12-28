package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
)

// acme is a project with private packages, their registry, and a platform that
// must never hear their names.
type acme struct {
	t        *testing.T
	registry string
	mu       sync.Mutex
	digest   string // of @acme/ui@1.0.0 in the registry
	toldTo   int    // requests the registry got
	heard    []string
	policy   string // of the organization
	sent     []record.Report
}

const (
	acmeUI = `"node_modules/@acme/ui":{"version":"1.0.0","resolved":"https://npm.acme.example/@acme/ui/-/ui-1.0.0.tgz","integrity":"sha512-YWJj"}`
	// acmeOld is one whose registry, REGISTRY, states no sha512, as GitLab does.
	acmeOld = `"node_modules/@acme/old":{"version":"1.0.0","resolved":"REGISTRY/@acme/old/-/old-1.0.0.tgz","integrity":"sha512-YWJj"}`
	leftPad = `"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-aA=="}`
)

func newAcme(t *testing.T) *acme {
	t.Helper()
	a := &acme{t: t, digest: "sha512-YWJj"}
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.toldTo++
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/@acme/ui":
			_, _ = fmt.Fprintf(w, `{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"dist":{"integrity":%q}}}}`, a.digest)
		case "/@acme/old": // as GitLab answers
			_, _ = fmt.Fprintf(w, `{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"dist":{"shasum":"00","tarball":%q}}}}`, a.registry+"/@acme/old/-/old-1.0.0.tgz")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(registry.Close)
	a.registry = registry.URL

	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	original := record.PublicKey
	record.PublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { record.PublicKey = original })
	signer := testutil.Signer(t)
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		address, _ := url.PathUnescape(r.URL.String())
		a.mu.Lock()
		a.heard = append(a.heard, address+" "+string(body))
		a.mu.Unlock()
		switch r.URL.Path {
		case "/v1/sign":
			var lf manifest.Lockfile
			if err := json.Unmarshal(body, &lf); err != nil {
				t.Error(err)
			}
			if err := signer.SignLockfile(r.Context(), &lf); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(api.SignResponse{Algorithm: lf.Signature.Algorithm, Value: lf.Signature.Value, PublicKey: lf.Signature.PublicKey})
		case "/v1/policy":
			_ = json.NewEncoder(w).Encode(api.PolicyResponse{Text: a.policy})
		case "/v1/records":
			rec := record.Record{ID: "rec_1"}
			if err := json.Unmarshal(body, &rec.Report); err != nil {
				t.Error(err)
			}
			a.sent = append(a.sent, rec.Report)
			envelope, err := record.Sign(rec, key, "k")
			if err != nil {
				t.Error(err)
			}
			raw, _ := json.Marshal(envelope)
			_ = json.NewEncoder(w).Encode(api.RecordResponse{ID: rec.ID, Envelope: raw})
		case "/v1/lockfile":
			_, _ = w.Write([]byte(`{"ok":true,"tools_watched":1}`))
		case "/v1/resolve/batch":
			var asked struct {
				Refs []api.BatchRef `json:"refs"`
			}
			_ = json.Unmarshal(body, &asked)
			var items []api.BatchItem
			for _, ref := range asked.Refs {
				items = append(items, api.BatchItem{ResolveResponse: api.ResolveResponse{Ecosystem: ref.Ecosystem, Reference: ref.Reference, Hash: "sha512-aA==", Algorithm: "sha512", PublishedAt: time.Now().AddDate(-1, 0, 0)}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": items})
		default:
			_, _ = w.Write([]byte(`{"hash":"sha512-aA==","algorithm":"sha512","version":"2.0.0"}`))
		}
	}))
	t.Cleanup(platform.Close)

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("npm_config_userconfig", "")
	t.Setenv("SCG_PLATFORM_URL", platform.URL)
	t.Setenv("SCG_API_KEY", "scg_test")
	t.Setenv("SCG_CONFIG_DIR", t.TempDir())
	t.Setenv("SCG_REPO", "github.com/x/y")
	if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte(strings.TrimPrefix(registry.URL, "http:")+"/:_authToken=s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	a.declare(a.registry)
	a.lock(acmeUI, leftPad)
	return a
}

func (a *acme) write(name, text string) {
	a.t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		a.t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		a.t.Fatal(err)
	}
}

func (a *acme) declare(registry string) {
	a.write(policy.FileName, "version: 1\nprivate:\n  - {package: 'npm:@acme/*', registry: '"+registry+"'}\n  - {package: 'pypi:acme-*'}\n  - {package: 'docker:registry.acme.example/*'}\n")
}

func (a *acme) lock(entries ...string) {
	a.write("package-lock.json", `{"lockfileVersion":3,"packages":{`+strings.ReplaceAll(strings.Join(entries, ","), "REGISTRY", a.registry)+`}}`)
}

// run runs a command and says what it printed and with which code it would end.
func (a *acme) run(command string, args ...string) (output string, code int) {
	a.t.Helper()
	var err error
	stderr := os.Stderr
	output = captureStdout(a.t, func() {
		os.Stderr = os.Stdout
		defer func() { os.Stderr = stderr }()
		switch command {
		case "init", "update":
			err = runInit(a.t.Context(), command, args)
		case "check":
			err = runCheck(a.t.Context(), args)
		case "audit":
			err = runAudit(a.t.Context(), args)
		case "scope":
			err = runScope(a.t.Context(), args)
		case "watch":
			err = runWatch(a.t.Context(), args)
		case "add":
			err = runAdd(a.t.Context(), args)
		}
	})
	if err != nil {
		output += err.Error()
	}
	return output, exitCodeFor(err)
}

func (a *acme) wants(wantCode int, want, command string, args ...string) {
	a.t.Helper()
	out, code := a.run(command, args...)
	if code != wantCode || !strings.Contains(out, want) {
		a.t.Errorf("%s %v: exit code %d, want %d with %q:\n%s", command, args, code, wantCode, want, out)
	}
}

func (a *acme) platformHeardNothing() {
	a.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.heard) == 0 {
		a.t.Error("the platform was not asked at all, so this shows nothing")
	}
	for _, request := range a.heard {
		if strings.Contains(strings.ToLower(request), "acme") || strings.Contains(request, "s3cret") {
			a.t.Errorf("the platform heard of a private package: %s", request)
		}
	}
}

func TestPrivatePackages_ThePlatformNeverHearsOfThem(t *testing.T) {
	a := newAcme(t)
	a.policy = "version: 1\nrules: {yanked: block}\n"
	a.lock(acmeUI, acmeOld, leftPad)
	a.write("requirements.txt", "acme-lib==1.0\nAcme_Other>=2\ngit+https://git.example/acme-x\n-e git+https://git.example/x#egg=acme-x\n--extra-index-url https://pypi.acme.example/simple\nhttpx==0.28.1\n")
	a.write("Dockerfile", "ARG V\nCOPY --from=registry.acme.example/$V x y\nFROM registry.acme.example/base:1\nFROM registry.acme.example/base:$V\nFROM node:20\n")
	a.write(".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - {id: tool, uses: 'docker://registry.acme.example/tool:1'}\n      - {id: var, uses: 'docker://registry.acme.example/tool:${{ matrix.v }}'}\n      - {id: open, uses: 'docker://alpine:3'}\n")

	a.wants(ExitClean, "scg.private.lock", "init", "--watch")
	public, err := os.ReadFile("scg.lock")
	if err != nil || strings.Contains(strings.ToLower(string(public)), "acme") {
		t.Errorf("scg.lock names private packages (%v):\n%s", err, public)
	}
	hidden, err := os.ReadFile("scg.private.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"@acme/ui@1.0.0", "@acme/old@1.0.0", "acme-lib@1.0", "Acme_Other", "registry.acme.example/base:1", "registry.acme.example/tool:1", "egg=acme-x", "git.example/acme-x", "tool:${{ matrix.v }}", "sha512-YWJj", "states no sha512"} {
		if !strings.Contains(string(hidden), want) {
			t.Errorf("scg.private.lock lacks %s:\n%s", want, hidden)
		}
	}

	a.wants(ExitClean, "registry.acme.example/tool:1", "check", "--record") // listed as not covered
	a.wants(ExitOperational, "declared private", "audit")                   // no profile
	a.wants(ExitOperational, "declared private", "scope", "--step", "tool")
	a.wants(ExitClean, "Watching", "watch")
	a.wants(ExitClean, "Commit both", "update")

	in, _ := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": ".", "tool_input": map[string]string{"command": "npm i @acme/ui left-pad && pip install acme-lib && npx @acme/gone"}})
	var out bytes.Buffer
	if err := doHook(t.Context(), newClient(), bytes.NewReader(in), &out); err != nil || !strings.Contains(out.String(), `"ask"`) || strings.Count(out.String(), "declared private") != 3 {
		t.Errorf("hook: %s, %v", out.String(), err)
	}
	out.Reset()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_packages","arguments":{"packages":[{"ecosystem":"npm","name":"@acme/ui"},{"ecosystem":"pypi","name":"ACME.lib","version":"1.0"},{"ecosystem":"npm","name":"left-pad"}]}}}`
	if err := mcpServer(newClient()).Serve(t.Context(), strings.NewReader(call), &out); err != nil || strings.Count(out.String(), `"unchecked"`) < 2 {
		t.Errorf("mcp: %s, %v", out.String(), err)
	}
	a.wants(ExitOperational, "is not known", "add", "--dry-run", "npm:@acme/ui")
	a.wants(ExitOperational, "npm only", "add", "--dry-run", "pypi:acme-lib")
	a.platformHeardNothing()

	// Also not once they are no longer declared.
	a.write(policy.FileName, "version: 1")
	a.wants(ExitFinding, "another registry than recorded: @acme/ui", "check", "--sarif", "out.sarif", "--record")
	a.wants(ExitFinding, "another registry than recorded: registry.acme.example/tool:1", "check")
	a.wants(ExitFinding, "", "audit")
	a.wants(ExitOperational, "declared private", "scope", "--step", "tool")
	a.write("scg.private.lock", `{"version":1}`)
	a.wants(ExitFinding, "not the file that was signed", "scope", "--step", "tool")
	a.platformHeardNothing()
	if !slices.ContainsFunc(a.heard, func(s string) bool { return strings.HasPrefix(s, "/v1/policy") }) || len(a.sent) != 2 {
		t.Errorf("policy or records were not asked for, so this says nothing about them: %d records", len(a.sent))
	}
}

func TestPrivatePackages_WatchRefusesAnOlderRecord(t *testing.T) {
	a := newAcme(t)
	declared, _ := os.ReadFile(policy.FileName)
	a.write(policy.FileName, "version: 1")
	a.wants(ExitFinding, "", "init") // the platform has another digest of @acme/ui
	a.lock(strings.Replace(acmeUI, "sha512-YWJj", "sha512-aA==", 1), leftPad)
	a.wants(ExitClean, "", "init")
	a.write(policy.FileName, string(declared))
	a.heard = nil
	a.wants(ExitFinding, "scg update", "watch")
	if len(a.heard) != 0 {
		t.Errorf("uploaded: %v", a.heard)
	}
	a.wants(ExitFinding, "recorded from the public registry", "check")
	a.platformHeardNothing()
}

// An address in what is not covered can name one as well.
func TestPrivatePackages_WatchRefusesWhatIsNotCovered(t *testing.T) {
	a := newAcme(t)
	declared, _ := os.ReadFile(policy.FileName)
	a.write(policy.FileName, "version: 1")
	a.lock(leftPad)
	a.write("requirements.txt", "git+https://git.example/acme-x\n")
	a.wants(ExitClean, "", "init")
	a.write(policy.FileName, string(declared))
	a.heard = nil
	a.wants(ExitFinding, "scg update", "watch")
	if len(a.heard) != 0 {
		t.Errorf("uploaded: %v", a.heard)
	}
}

// What a package from elsewhere under a private name leads to.
func TestPrivatePackages_FromElsewhereAreAFinding(t *testing.T) {
	a := newAcme(t)
	a.wants(ExitClean, "Commit both", "init")
	a.wants(ExitClean, "no drift", "check")

	// The same version, but the file npmjs has.
	a.lock(strings.NewReplacer("npm.acme.example", "registry.npmjs.org", "YWJj", "ZXZpbA==").Replace(acmeUI), leftPad)
	a.wants(ExitFinding, "public package of the same name", "check")
	a.wants(ExitFinding, "public package of the same name", "audit")
	a.wants(ExitFinding, "public package of the same name", "update")

	// A higher version, which only npmjs has.
	a.lock(strings.NewReplacer("npm.acme.example", "registry.npmjs.org", "1.0.0", "99.0.0").Replace(acmeUI), leftPad)
	a.wants(ExitFinding, "declared private", "check")
	a.wants(ExitFinding, "public package of the same name", "update")
	a.lock(strings.ReplaceAll(acmeUI, "1.0.0", "99.0.0"), leftPad)
	a.wants(ExitFinding, "from elsewhere is not yours", "update")

	// The registry has another file now.
	a.lock(acmeUI, leftPad)
	a.digest = "sha512-ZXZpbA=="
	a.wants(ExitFinding, "CRITICAL DRIFT", "check")
	a.digest = "sha512-YWJj"
	a.wants(ExitClean, "no drift", "check")

	// The address was changed: nobody is asked before a new record.
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the new address was asked") }))
	defer other.Close()
	a.declare(other.URL)
	before := a.toldTo
	a.wants(ExitFinding, "another registry than recorded", "check")
	if a.toldTo != before {
		t.Error("the old address was asked")
	}
	a.declare(a.registry)

	// The registry is down: not verified, and no finding.
	a.write(filepath.Join(os.Getenv("HOME"), ".npmrc"), "registry="+a.registry)
	a.wants(ExitOperational, "without credentials", "check")
	a.platformHeardNothing()
}

func TestPrivateRecord_IsCoveredByTheSignature(t *testing.T) {
	a := newAcme(t)
	a.wants(ExitClean, "", "init")
	record, err := os.ReadFile("scg.private.lock")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"another digest":    strings.Replace(string(record), "sha512-YWJj", "sha512-ZXZpbA==", 1),
		"an unknown field":  strings.Replace(string(record), `"nonce"`, `"x":1,"nonce"`, 1),
		"something after":   string(record) + "{}",
		"another version":   strings.Replace(string(record), `"version": 1`, `"version": 2`, 1),
		"nothing":           "",
		"without a package": `{"version":1,"nonce":"","pipelines":[]}`,
	} {
		a.write("scg.private.lock", text)
		if out, code := a.run("check"); code != ExitFinding || strings.Contains(out, "verified") {
			t.Errorf("%s: exit code %d: %s", name, code, out)
		}
	}
	// Other line ends are no other content.
	a.write("scg.private.lock", strings.ReplaceAll(string(record), "\n", "\r\n"))
	a.wants(ExitClean, "", "check")
	if err := os.Remove("scg.private.lock"); err != nil {
		t.Fatal(err)
	}
	a.wants(ExitFinding, "is missing", "check")

	// Without private packages there is no second file.
	a.write("scg.private.lock", string(record))
	a.lock(leftPad)
	a.wants(ExitClean, "", "update")
	if _, err := os.Stat("scg.private.lock"); !os.IsNotExist(err) {
		t.Errorf("a record of private packages is left: %v", err)
	}
}

func TestAdd_PrivatePackages(t *testing.T) {
	a := newAcme(t)
	if err := os.Remove("package-lock.json"); err != nil {
		t.Fatal(err)
	}
	a.write("package.json", "{}")
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script := "#!/bin/sh\ncase \"$*\" in *--package-lock-only*) cp \"$LOCK\" package-lock.json;; *) echo \"$@\" >> " + log + ";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LOCK", filepath.Join(bin, "lock"))

	evil := strings.NewReplacer("npm.acme.example", "registry.npmjs.org", "YWJj", "ZXZpbA==").Replace(acmeUI)
	for name, tt := range map[string]struct {
		packages, lock string
		key            string
		code           int
		want           string
	}{
		"from the private registry":                           {"@acme/ui", acmeUI, "k", ExitClean, "@acme/ui@1.0.0"},
		"without a key":                                       {"@acme/ui", acmeUI, "", ExitClean, "@acme/ui@1.0.0"},
		"npmjs has one of this name":                          {"@acme/ui", evil, "k", ExitFinding, "another file than the one " + a.registry},
		"no digest in the lock file":                          {"@acme/ui", strings.Replace(acmeUI, "sha512-YWJj", "", 1), "k", ExitOperational, "is not known"},
		"a version it does not have":                          {"@acme/ui@2.0.0", strings.ReplaceAll(acmeUI, "1.0.0", "2.0.0"), "k", ExitFinding, "does not have @acme/ui@2.0.0"},
		"a name it does not have":                             {"@acme/new", acmeUI, "k", ExitFinding, "does not have @acme/new"},
		"no digest in the registry":                           {"@acme/old", acmeOld, "k", ExitOperational, "states no sha512"},
		"npmjs, with the same file":                           {"@acme/ui", strings.Replace(acmeUI, "npm.acme.example", "registry.npmjs.org", 1), "k", ExitFinding, "another file than the one"},
		"npmjs, and no digest in the registry":                {"@acme/old", strings.Replace(acmeOld, "REGISTRY", "https://registry.npmjs.org", 1), "k", ExitFinding, "another file than the one"},
		"brought along":                                       {"left-pad@1.3.0", leftPad + "," + acmeUI, "k", ExitClean, "left-pad"},
		"brought along, without a key":                        {"left-pad@1.3.0", leftPad + "," + acmeUI, "", ExitClean, "left-pad"},
		"brought along, unclear":                              {"left-pad@1.3.0", leftPad + `,"node_modules/x":{"version":"1.0.0","resolved":"evil/x","integrity":"sha512-aA=="}`, "k", ExitOperational, "in a form scg knows"},
		"brought along from npmjs, no digest in the registry": {"left-pad", leftPad + "," + strings.Replace(acmeOld, "REGISTRY", "https://registry.npmjs.org", 1), "k", ExitFinding, "@acme/old@1.0.0"},
		"brought along from npmjs":                            {"left-pad@1.3.0", leftPad + "," + evil, "k", ExitFinding, "@acme/ui@1.0.0"},
		"brought along from npmjs, by nobody":                 {"left-pad@1.3.0", leftPad + "," + evil, "", ExitFinding, "@acme/ui@1.0.0"},
	} {
		t.Setenv("SCG_API_KEY", tt.key)
		a.write(os.Getenv("LOCK"), `{"lockfileVersion":3,"packages":{`+strings.ReplaceAll(tt.lock, "REGISTRY", a.registry)+`}}`)
		out, code := a.run("add", tt.packages)
		_, err := os.Stat(log)
		if code != tt.code || (err == nil) != (code == ExitClean) || !strings.Contains(out, tt.want) {
			t.Errorf("%s: exit code %d, want %d with %q, installed %v:\n%s", name, code, tt.code, tt.want, err == nil, out)
		}
		_ = os.Remove(log)
		_ = os.Remove("package-lock.json")
	}

	// Two policies judge it, and both say what the private registry answered.
	a.policy = "version: 1\nrules: {not_found: block}"
	t.Setenv("SCG_API_KEY", "k")
	if out, code := a.run("add", "--dry-run", "@acme/new"); code != ExitFinding || !strings.Contains(out, "(policy of the organization)") || strings.Contains(out, "the public registry") {
		t.Errorf("two policies: exit code %d:\n%s", code, out)
	}
	a.platformHeardNothing()
}

// A lock file that names the public registry for a private name is a finding,
// also where there is no digest to compare.
func TestPrivatePackages_FromAPublicHost(t *testing.T) {
	a := newAcme(t)
	a.lock(acmeOld, leftPad)
	a.wants(ExitClean, "Commit both", "init")
	a.wants(ExitClean, "no drift", "check")
	for name, tt := range map[string]struct {
		old, new string
		want     string
	}{
		"where npm keeps it":   {"REGISTRY", "https://registry.npmjs.org", "takes it from the public registry"},
		"at another path":      {"REGISTRY/@acme/old", "https://registry.npmjs.org/x", "takes it from the public registry"},
		"written differently":  {"REGISTRY", "http://Registry.NPMJS.org.:443", "takes it from the public registry"},
		"without a sha512":     {`REGISTRY/@acme/old/-/old-1.0.0.tgz","integrity":"sha512-YWJj"`, `http://registry.yarnpkg.com/x.tgz"`, "takes it from the public registry"},
		"from any other host":  {"REGISTRY", "https://evil.example", "not the file"},
		"of another project":   {"REGISTRY/@acme/old", "REGISTRY/other/@acme/old", "not the file"},
		"foreign, no sha512":   {`REGISTRY/@acme/old/-/old-1.0.0.tgz","integrity":"sha512-YWJj"`, `https://evil.example/x.tgz"`, "does not take it from the declared registry"},
		"unreadable host":      {`REGISTRY/@acme/old/-/old-1.0.0.tgz","integrity":"sha512-YWJj"`, `https://evil example/x.tgz"`, "does not take it from the declared registry"},
		"project, no sha512":   {`REGISTRY/@acme/old/-/old-1.0.0.tgz","integrity":"sha512-YWJj"`, `REGISTRY/other/old-1.0.0.tgz"`, "not the file"},
		"the file it recorded": {"", "", ""},
	} {
		a.lock(strings.Replace(acmeOld, tt.old, tt.new, 1), leftPad)
		if tt.want == "" {
			a.wants(ExitClean, "", "check")
			continue
		}
		if out, code := a.run("check"); code != ExitFinding || !strings.Contains(out, "@acme/old") {
			t.Errorf("%s: check: exit code %d:\n%s", name, code, out)
		}
		a.wants(ExitFinding, tt.want, "update")
	}
	// Where the addresses cannot be compared, nothing is recorded.
	for _, resolved := range []string{"", `"resolved":"REGISTRY/x/../@acme/old/-/old-1.0.0.tgz",`, `"resolved":"REGISTRY/@acme%2fold/-/old-1.0.0.tgz",`} {
		a.lock(strings.Replace(acmeOld, `"resolved":"REGISTRY/@acme/old/-/old-1.0.0.tgz",`, resolved, 1), leftPad)
		a.wants(ExitFinding, "@acme/old", "check")
		a.wants(ExitOperational, "not verified", "update")
	}
	// The file the registry states needs no digest, and one of the repository no registry.
	a.lock(strings.Replace(acmeOld, `,"integrity":"sha512-YWJj"`, "", 1), strings.Replace(acmeUI, `https://npm.acme.example/@acme/ui/-/ui-1.0.0.tgz","integrity":"sha512-YWJj"`, `file:vendor/ui.tgz"`, 1), leftPad)
	a.wants(ExitClean, "", "update")
	a.wants(ExitClean, "", "check")
	a.platformHeardNothing()

	// With the digest the private registry has.
	a.lock(acmeUI, leftPad)
	a.wants(ExitClean, "", "init")
	a.lock(strings.Replace(acmeUI, "npm.acme.example", "registry.npmjs.org", 1), leftPad)
	a.wants(ExitFinding, "takes it from the public registry", "check")
	a.wants(ExitFinding, "takes it from the public registry", "audit")
}

// What scg cannot be sure to read as the package manager does is refused, but only
// where there are private packages.
func TestPrivatePackages_UnclearEntries(t *testing.T) {
	a := newAcme(t)
	a.lock(leftPad)
	a.wants(ExitClean, "", "init")
	declared, _ := os.ReadFile(policy.FileName)
	for name, file := range map[string][2]string{
		"two addresses": {"package-lock.json", `{"packages":{` + leftPad + `},"dependencies":{"@acme/ui":{"version":"https://evil.example/x.tgz","resolved":"` + a.registry + `/x.tgz"}}}`},
		"another name":  {"package-lock.json", `{"packages":{` + strings.Replace(leftPad, "left-pad", "@acme/ui", 1) + `}}`},
		"further keys":  {"pnpm-lock.yaml", "packages:\n  'x@1.0.0': {resolution: {tarball: 'https://evil.example/x.tgz', path: x}}\n"},
	} {
		a.write(policy.FileName, string(declared))
		if name == "another name" {
			a.write(file[0], strings.Replace(file[1], `"version"`, `"name":"left-pad","version"`, 1))
		} else {
			a.write(file[0], file[1])
		}
		for _, command := range []string{"check", "audit", "update"} {
			if out, code := a.run(command); code != ExitFinding || !strings.Contains(out, "not clear which package it is") {
				t.Errorf("%s: %s: exit code %d:\n%s", name, command, code, out)
			}
		}
		a.write(policy.FileName, "version: 1")
		if out, _ := a.run("check"); strings.Contains(out, "not clear which package it is") {
			t.Errorf("%s: without private packages:\n%s", name, out)
		}
		_ = os.Remove("pnpm-lock.yaml")
	}
}
