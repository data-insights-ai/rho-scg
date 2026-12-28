package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
)

// orgPlatform is a platform with a policy of the organization and records. It
// knows good@1.0.0 (withdrawn) and moved@1.0.0 (another digest than recorded);
// it cannot answer for busy@1.0.0.
type orgPlatform struct {
	policy       string
	policyStatus int
	recordStatus int
	signed       func(*record.Record) // changes what is signed
	key          ed25519.PrivateKey

	policyReads int
	sent        []record.Report
	raw         []string
	dir, lock   string
}

func newOrgPlatform(t *testing.T, tools ...string) *orgPlatform {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &orgPlatform{key: key, dir: t.TempDir()}
	p.lock = filepath.Join(p.dir, "scg.lock")
	original := record.PublicKey
	record.PublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { record.PublicKey = original })

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/resolve/{eco}/{ref}", func(w http.ResponseWriter, r *http.Request) {
		switch name, _, _ := strings.Cut(r.PathValue("ref"), "@"); name {
		case "good":
			_, _ = w.Write([]byte(`{"hash":"sha512-YWJj","published_at":"2020-01-01T00:00:00Z","notices":[{"kind":"yanked","detail":"withdrawn"}]}`))
		case "moved":
			_, _ = w.Write([]byte(`{"hash":"sha512-b3RoZXI=","published_at":"2020-01-01T00:00:00Z"}`))
		case "hangs":
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusConflict)
		}
	})
	mux.HandleFunc("GET /v1/newest/{eco}/{name}", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"version":"1.0.0"}`)) })
	mux.HandleFunc("POST /v1/resolve/batch", func(w http.ResponseWriter, r *http.Request) {
		var asked struct {
			Refs []api.BatchRef `json:"refs"`
		}
		_ = json.NewDecoder(r.Body).Decode(&asked)
		var items []api.BatchItem
		for _, ref := range asked.Refs {
			items = append(items, api.BatchItem{ResolveResponse: api.ResolveResponse{Ecosystem: ref.Ecosystem, Reference: ref.Reference, Hash: "sha512-YWJj",
				PublishedAt: time.Now().AddDate(-1, 0, 0), Notices: []api.Notice{{Kind: api.NoticeYanked, Detail: "withdrawn"}}}})
		}
		if strings.HasPrefix(asked.Refs[0].Reference, "good") && len(asked.Refs) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": items})
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		p.policyReads++
		if p.policyStatus != 0 {
			w.WriteHeader(p.policyStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(api.PolicyResponse{Text: p.policy})
	})
	mux.HandleFunc("POST /v1/records", func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		p.raw = append(p.raw, body.String())
		if p.recordStatus != 0 {
			w.WriteHeader(p.recordStatus)
			_, _ = w.Write([]byte(`{"error":"more entries than allowed"}`))
			return
		}
		rec := record.Record{ID: "rec_1", Organization: "acme", RecordedAt: time.Now(), RecordedBy: "ci"}
		if err := json.Unmarshal(body.Bytes(), &rec.Report); err != nil {
			t.Error(err)
		}
		p.sent = append(p.sent, rec.Report)
		if p.signed != nil {
			p.signed(&rec)
		}
		envelope, err := record.Sign(rec, p.key, "k")
		if err != nil {
			t.Error(err)
		}
		raw, _ := json.Marshal(envelope)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.RecordResponse{ID: rec.ID, RecordedAt: rec.RecordedAt, Envelope: raw})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("SCG_PLATFORM_URL", srv.URL)
	t.Setenv("SCG_API_KEY", "scg_test")
	t.Setenv("SCG_CONFIG_DIR", t.TempDir())
	for _, k := range []string{"SCG_REPO", "GITHUB_REPOSITORY", "CI_PROJECT_URL", "GITHUB_SHA", "CI_COMMIT_SHA"} {
		t.Setenv(k, "")
	}

	var entries []manifest.ToolEntry
	var packages []string
	for _, name := range tools {
		entries = append(entries, manifest.ToolEntry{Ecosystem: "npm", Reference: name + "@1.0.0", Hash: "sha512-YWJj", Algorithm: "sha512"})
		packages = append(packages, fmt.Sprintf(`"node_modules/%s":{"version":"1.0.0","resolved":"https://registry.npmjs.org/%s/-/%s-1.0.0.tgz","integrity":"sha512-YWJj"}`, name, name, name))
	}
	lf := testutil.Lockfile(append(entries, entries...)...) // a tool in two steps
	if err := testutil.Signer(t).SignLockfile(t.Context(), lf); err != nil {
		t.Fatal(err)
	}
	if err := manifest.WriteLockfile(p.lock, lf); err != nil {
		t.Fatal(err)
	}
	p.write(t, "package-lock.json", `{"lockfileVersion":3,"packages":{`+strings.Join(packages, ",")+`}}`)
	p.write(t, ".git/config", "[remote \"origin\"]\n\turl = https://dana:hunter2@github.com/Acme/App.git\n")
	p.write(t, ".git/HEAD", strings.Repeat("a1", 20)+"\n")
	return p
}

func (p *orgPlatform) write(t *testing.T, name, text string) {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p *orgPlatform) check(t *testing.T, flags ...string) error {
	t.Helper()
	return runCheck(t.Context(), append([]string{"--root", p.dir, "--workflows", filepath.Join(p.dir, ".github", "workflows"), "--lockfile", p.lock}, flags...))
}

const blocksYanked = "version: 1\nrules: {yanked: block}\n"

func acceptedBy(who string) string {
	return blocksYanked + "exceptions: [{package: 'npm:good', rule: yanked, reason: replaced soon, by: " + who + "}]\n"
}

func TestCheck_AppliesThePolicyOfTheOrganization(t *testing.T) {
	p := newOrgPlatform(t, "good")
	for name, tt := range map[string]struct {
		organization, repository string
		status, code             int
	}{
		"none":                                      {code: ExitClean},
		"an older platform":                         {status: http.StatusNotFound, code: ExitClean},
		"the organization refuses":                  {organization: blocksYanked, code: ExitFinding},
		"the repository cannot accept for it":       {organization: blocksYanked, repository: acceptedBy("Dana"), code: ExitFinding},
		"it cannot accept for the repository":       {organization: acceptedBy("Dana"), repository: blocksYanked, code: ExitFinding},
		"only the organization, with its exception": {organization: acceptedBy("Dana"), code: ExitClean},
		"not to be fetched":                         {status: http.StatusForbidden, code: ExitOperational},
		"not to be read":                            {organization: "version: 9", code: ExitOperational},
		"not to be fetched, but refused here":       {status: http.StatusForbidden, repository: blocksYanked, code: ExitFinding},
	} {
		p.policy, p.policyStatus, p.policyReads = tt.organization, tt.status, 0
		_ = os.Remove(filepath.Join(p.dir, policy.FileName))
		if tt.repository != "" {
			p.write(t, policy.FileName, tt.repository)
		}
		if err := p.check(t); exitCodeFor(err) != tt.code {
			t.Errorf("%s: %v, want exit code %d", name, err, tt.code)
		}
		if p.policyReads != 1 {
			t.Errorf("%s: read %d times", name, p.policyReads)
		}
	}

	_ = os.Remove(filepath.Join(p.dir, policy.FileName))
	p.policy, p.policyStatus, p.policyReads = blocksYanked, 0, 0
	t.Setenv("SCG_API_KEY", "")
	if err := p.check(t); err != nil || p.policyReads != 0 {
		t.Errorf("without a key: %v, asked %d times", err, p.policyReads)
	}
}

// What was found is worth more than a policy that is missing.
func TestCheck_DriftIsReportedWithoutThePolicy(t *testing.T) {
	p := newOrgPlatform(t, "moved")
	p.policyStatus = http.StatusForbidden
	if err := p.check(t); exitCodeFor(err) != ExitFinding || !strings.Contains(err.Error(), "drift") {
		t.Error(err)
	}
}

func TestBeforeAnInstall_ThePolicyOfTheOrganization(t *testing.T) {
	p := newOrgPlatform(t, "good")
	t.Chdir(t.TempDir())
	hook := func(command string) string {
		in, _ := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": p.dir, "tool_input": map[string]string{"command": command}})
		var out bytes.Buffer
		if err := doHook(t.Context(), newClient(), bytes.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	call := func() string {
		var out bytes.Buffer
		in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_packages","arguments":{"packages":[{"ecosystem":"npm","name":"good"}]}}}`
		if err := mcpServer(newClient()).Serve(t.Context(), strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	add := func() int { return exitCodeFor(runAdd(t.Context(), []string{"--dry-run", "npm:good"})) }

	if hook("go test ./..."); p.policyReads != 0 {
		t.Error("the policy is read for a command that installs nothing")
	}
	p.policy = blocksYanked
	if got := hook("npm install good"); !strings.Contains(got, `"deny"`) || !strings.Contains(got, "(policy of the organization)") {
		t.Errorf("hook: %s", got)
	}
	if got := call(); !strings.Contains(got, `"action":"block"`) || !strings.Contains(got, `"organization_policy":true`) || !strings.Contains(got, `"source":"organization"`) {
		t.Errorf("mcp: %s", got)
	}
	if got := add(); got != ExitFinding {
		t.Errorf("add: exit code %d", got)
	}
	p.policy = acceptedBy("Dana") // without .scg.yaml the defaults have no say beside it
	if got := hook("npm install good"); got != "" {
		t.Errorf("hook, accepted: %s", got)
	}
	p.policyStatus = http.StatusForbidden
	if got := hook("npm install good"); !strings.Contains(got, `"ask"`) || !strings.Contains(got, "policy of your organization") {
		t.Errorf("hook without the policy: %s", got)
	}
	if got := call(); !strings.Contains(got, `"isError":true`) {
		t.Errorf("mcp without the policy: %s", got)
	}
	if got := add(); got != ExitOperational {
		t.Errorf("add without the policy: exit code %d", got)
	}
}

func TestRecord_SaysWhatWasFound(t *testing.T) {
	for name, tt := range map[string]struct {
		tools    []string
		policy   string
		code     int
		result   string
		statuses []string
	}{
		"passed":     {[]string{"good"}, acceptedBy("Dana"), ExitClean, record.ResultPassed, []string{"good@1.0.0 verified allow"}},
		"refused":    {[]string{"good"}, blocksYanked, ExitFinding, record.ResultFailed, []string{"good@1.0.0 verified block"}},
		"incomplete": {[]string{"good", "busy"}, "", ExitOperational, record.ResultIncomplete, []string{"good@1.0.0 verified ", "busy@1.0.0 unchecked "}},
		"drift":      {[]string{"good", "busy", "moved"}, "", ExitFinding, record.ResultFailed, []string{"good@1.0.0 verified ", "busy@1.0.0 unchecked ", "moved@1.0.0 changed "}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newOrgPlatform(t, tt.tools...)
			p.policy = tt.policy
			file := filepath.Join(p.dir, "record.json")
			if err := p.check(t, "--record-file", file); exitCodeFor(err) != tt.code {
				t.Fatalf("%v, want exit code %d", err, tt.code)
			}
			if len(p.sent) != 1 {
				t.Fatalf("%d reports", len(p.sent))
			}
			got := p.sent[0]
			lock, _ := fileDigest(p.lock)
			if got.Result != tt.result || got.Repo != "github.com/acme/app" || got.Commit != strings.Repeat("a1", 20) || got.LockfileSHA256 != lock || got.CheckedAt.IsZero() {
				t.Errorf("%+v", got)
			}
			if strings.Contains(p.raw[0], "hunter2") || strings.Contains(p.raw[0], "dana") {
				t.Error("the credentials of the remote were sent")
			}
			var statuses []string
			for _, e := range got.Entries {
				statuses = append(statuses, fmt.Sprintf("%s %s %s", e.Reference, e.Status, e.Action))
			}
			if !slices.Equal(statuses, tt.statuses) {
				t.Errorf("entries %q, want %q", statuses, tt.statuses)
			}
			if (len(got.Policies) == 1) != (tt.policy != "") {
				t.Errorf("policies %+v", got.Policies)
			}
			if tt.result == record.ResultPassed {
				if r := got.Entries[0].Reasons; len(r) != 1 || r[0].Source != record.SourceOrganization || r[0].AcceptedBy != "Dana" || r[0].Accepted != "replaced soon" {
					t.Errorf("the exception: %+v", r)
				}
			}
			var out bytes.Buffer
			if err := verifyRecord(file, &out); err != nil || !strings.Contains(out.String(), "rec_1") {
				t.Errorf("%v\n%s", err, out.String())
			}
		})
	}
}

// A record says why a check was not complete, and nothing an error quotes.
func TestRecord_SaysWhatWasMissing(t *testing.T) {
	const secret = "https://dana:hunter2@npm.acme.example"
	unreadable := func(t *testing.T, p *orgPlatform) { p.write(t, "package-lock.json", "{"+secret) }
	for name, tt := range map[string]struct {
		change func(t *testing.T, p *orgPlatform)
		tools  []string
		says   []string
	}{
		"complete":     {func(*testing.T, *orgPlatform) {}, []string{"good"}, nil},
		"key rejected": {func(_ *testing.T, p *orgPlatform) { p.policyStatus = http.StatusForbidden }, []string{"good"}, []string{"policy of the organization was not applied: the platform rejected"}},
		"both policies broken": {func(t *testing.T, p *orgPlatform) {
			p.policy = "version: " + secret
			p.write(t, policy.FileName, "version: "+secret)
		}, []string{"good"}, []string{"policy of the organization", "policy of the repository"}},
		"project files":       {unreadable, []string{"good"}, []string{"files of the project"}},
		"an entry, and drift": {func(*testing.T, *orgPlatform) {}, []string{"moved", "busy"}, []string{"1 of 2 entries"}},
		"all of it": {func(t *testing.T, p *orgPlatform) {
			unreadable(t, p)
			p.policyStatus = http.StatusForbidden
			p.write(t, policy.FileName, "version: x")
		}, []string{"busy"},
			[]string{"files of the project", "of the organization", "of the repository", "1 of 1 entries"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newOrgPlatform(t, tt.tools...)
			tt.change(t, p)
			file := filepath.Join(p.dir, "record.json")
			_ = p.check(t, "--record-file", file)
			if len(p.sent) != 1 {
				t.Fatalf("%d reports", len(p.sent))
			}
			got := p.sent[0].Problems
			if len(got) != len(tt.says) {
				t.Fatalf("%q, want %q", got, tt.says)
			}
			var out bytes.Buffer
			if err := verifyRecord(file, &out); err != nil {
				t.Fatal(err)
			}
			for i, want := range tt.says {
				if !strings.Contains(got[i], want) || len(got[i]) > 200 || !strings.Contains(out.String(), got[i]) {
					t.Errorf("%q, want %q, shown:\n%s", got[i], want, out.String())
				}
			}
			if strings.Contains(p.raw[0], "hunter2") || strings.Contains(p.raw[0], p.dir) {
				t.Errorf("quotes a file or names a local path: %s", p.raw[0])
			}
		})
	}
}

// Undeclared and not covered dependencies stand in the record.
func TestRecord_NamesWhatTheLockfileDoesNotHave(t *testing.T) {
	p := newOrgPlatform(t, "good")
	p.write(t, "requirements.txt", "flask>=3\nhttps://dana:hunter2@pypi.acme.example/x.whl\n")
	if err := p.check(t, "--record"); exitCodeFor(err) != ExitFinding {
		t.Fatal(err)
	}
	got := p.sent[0]
	if got.Result != record.ResultFailed || len(got.Undeclared) != 2 || len(got.NotCovered) != 2 || !strings.Contains(got.Undeclared[0]+got.Undeclared[1], "flask>=3") {
		t.Errorf("%+v", got)
	}
	if strings.Contains(p.raw[0], "hunter2") {
		t.Error("a password was sent")
	}
	if strings.Contains(p.raw[0], p.dir) || !strings.Contains(p.raw[0], " in requirements.txt") {
		t.Errorf("names a directory of this machine: %s", p.raw[0])
	}
}

// A record that could not be made spoils a check that passed, and hides no drift.
func TestRecord_NotMade(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(t *testing.T, p *orgPlatform)
		says   string
		sent   bool
	}{
		"no pinned key":  {func(*testing.T, *orgPlatform) { record.PublicKey = "" }, "no key to verify", false},
		"no key":         {func(t *testing.T, _ *orgPlatform) { t.Setenv("SCG_API_KEY", "") }, "scg login", false},
		"no repository":  {func(t *testing.T, p *orgPlatform) { p.write(t, ".git/config", "") }, "--repo", false},
		"too large":      {func(_ *testing.T, p *orgPlatform) { p.recordStatus = http.StatusRequestEntityTooLarge }, "too large for the platform", true},
		"refused":        {func(_ *testing.T, p *orgPlatform) { p.recordStatus = http.StatusBadRequest }, "more entries than allowed", true},
		"an older one":   {func(_ *testing.T, p *orgPlatform) { p.recordStatus = http.StatusNotFound }, "does not make records", true},
		"another plan":   {func(_ *testing.T, p *orgPlatform) { p.recordStatus = http.StatusPaymentRequired }, "more entries than allowed", true},
		"another signer": {func(_ *testing.T, p *orgPlatform) { _, p.key, _ = ed25519.GenerateKey(nil) }, "not signed by", true},
		"another report": {func(_ *testing.T, p *orgPlatform) { p.signed = func(r *record.Record) { r.Report.Result = "fine" } }, "something else", true},
		"a problem missing": {func(_ *testing.T, p *orgPlatform) {
			p.policyStatus = http.StatusForbidden
			p.signed = func(r *record.Record) { r.Report.Problems = nil }
		}, "something else", true},
		"an entry missing": {func(_ *testing.T, p *orgPlatform) { p.signed = func(r *record.Record) { r.Report.Entries = nil } }, "something else", true},
	} {
		for tool, code := range map[string]int{"good": ExitOperational, "moved": ExitFinding} {
			t.Run(name+"/"+tool, func(t *testing.T) {
				p := newOrgPlatform(t, tool)
				tt.change(t, p)
				file := filepath.Join(p.dir, "record.json")
				p.write(t, "record.json", "an older record")
				var err error
				out := captureStdout(t, func() { err = p.check(t, "--record-file", file, "--json") })
				if exitCodeFor(err) != code {
					t.Errorf("%v, want exit code %d", err, code)
				}
				var doc struct {
					Record struct{ Error string }
				}
				if err := json.Unmarshal([]byte(out), &doc); err != nil || !strings.Contains(doc.Record.Error, tt.says) {
					t.Errorf("%v: %s", err, out)
				}
				if (len(p.raw) > 0) != tt.sent {
					t.Errorf("sent: %q", p.raw)
				}
				if left, _ := os.ReadFile(file); tt.sent && len(left) > 0 {
					t.Errorf("left in the file: %s", left)
				}
			})
		}
	}
}

func TestRecord_NothingWithoutALockfile(t *testing.T) {
	p := newOrgPlatform(t, "good")
	p.write(t, "scg.lock", "{}")
	if err := p.check(t, "--record"); exitCodeFor(err) != ExitFinding || len(p.raw) != 0 {
		t.Errorf("%v, sent %q", err, p.raw)
	}
}

// Time that ran out for the rest neither hides drift nor prevents the record.
func TestRecord_AfterTheTimeRanOut(t *testing.T) {
	for tool, tt := range map[string]struct {
		code   int
		result string
	}{"good": {ExitOperational, record.ResultIncomplete}, "moved": {ExitFinding, record.ResultFailed}} {
		p := newOrgPlatform(t, tool, "hangs")
		err := p.check(t, "--record", "--timeout", "4s")
		if exitCodeFor(err) != tt.code || len(p.sent) != 1 || p.sent[0].Result != tt.result || !slices.Contains(p.sent[0].Problems, "The time limit of 3s ran out.") {
			t.Errorf("%s: %v, sent %+v", tool, err, p.sent)
		}
	}
}

// A check that ran out of time leaves enough of the limit to record it.
func TestRecording_KeepsTheTimeLimit(t *testing.T) {
	for limit, want := range map[time.Duration]time.Duration{0: 0, 5 * time.Minute: 270 * time.Second, 8 * time.Second: 6 * time.Second} {
		if got := (&recording{wanted: true}).forCheck(limit); got != want {
			t.Errorf("%s: %s, want %s", limit, got, want)
		}
		if got := (&recording{}).forCheck(limit); got != limit {
			t.Errorf("%s without a record: %s", limit, got)
		}
	}
}

func TestVerifyRecord(t *testing.T) {
	p := newOrgPlatform(t, "good")
	entry := func(name, status string) record.Entry {
		return record.Entry{Ecosystem: "npm", Reference: name, Digest: "sha512-YWJj", Status: status}
	}
	rec := record.Record{
		ID: "rec_\x1b]0;x\x07", Organization: "ac\x1b[31mme", RecordedAt: time.Now(),
		Report: record.Report{
			Repo: "github.com/acme/app\r\n  forged", Result: record.ResultPassed, CheckedAt: time.Now(),
			Entries:    []record.Entry{entry("same@1", record.StatusVerified), entry("other@1", record.StatusVerified), entry("un\u202eknown@1", "\x1b[2Junchecked")},
			Problems:   []string{"no\x1b[2J policy"},
			NotCovered: []string{"yarn.lock\u009b2J: not read"},
		},
		Confirmations: []record.Confirmation{{Ecosystem: "npm", Reference: "same@1", Digest: "sha512-YWJj"}, {Ecosystem: "npm", Reference: "other@1", Digest: "sha512-eA=="}},
	}
	write := func(key ed25519.PrivateKey) string {
		envelope, err := record.Sign(rec, key, "k")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(envelope)
		p.write(t, "r.json", string(raw))
		return filepath.Join(p.dir, "r.json")
	}
	var out bytes.Buffer
	if err := verifyRecord(write(p.key), &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.ContainsAny(text, "\x1b\x07\r\u009b\u202e") {
		t.Errorf("control characters reach the terminal: %q", text)
	}
	reported, own, ok := strings.Cut(text, "What the platform itself knew")
	if !ok || !strings.Contains(reported, "its own word") || !strings.Contains(reported, "3: 2 verified, 0 changed, 1 not verified") {
		t.Errorf("reported:\n%s", reported)
	}
	for _, want := range []string{"1 of 3 entries", "Another digest (1)", "other@1 (npm): sha512-eA==", "Nothing (1)"} {
		if !strings.Contains(own, want) {
			t.Errorf("%q is missing:\n%s", want, own)
		}
	}

	_, stranger, _ := ed25519.GenerateKey(nil)
	path := write(stranger)
	p.write(t, "text", "hello")
	for name, tt := range map[string]struct {
		args []string
		code int
	}{
		"another signer": {[]string{"verify", path}, ExitFinding},
		"no record":      {[]string{"verify", filepath.Join(p.dir, "text")}, ExitFinding},
		"no file":        {[]string{"verify", filepath.Join(p.dir, "none")}, ExitOperational},
		"no verb":        {[]string{path}, ExitUsage},
		"nothing":        {nil, ExitUsage},
	} {
		if err := runRecord(tt.args); exitCodeFor(err) != tt.code {
			t.Errorf("%s: %v, want exit code %d", name, err, tt.code)
		}
	}
	record.PublicKey = ""
	if err := runRecord([]string{"verify", path}); exitCodeFor(err) != ExitOperational {
		t.Errorf("without a pinned key: %v", err)
	}
}
