package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/advise"
	"github.com/data-insights-ai/rho-scg/internal/install"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/rules"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/policy"
)

// packagePlatform knows a few packages:
//
//	good     old, nothing unusual      fresh    published an hour ago
//	slow     its history is known only when asked again
//	stale    not confirmed lately      busy     no answer yet
func packagePlatform(t *testing.T) *platform.Client {
	t.Helper()
	old, fresh := time.Now().AddDate(-1, 0, 0), time.Now().Add(-time.Hour)
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/v1/newest/"); ok {
			_, name, _ = strings.Cut(name, "/")
			if name == "missing" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"no such package","code":"not_found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"version": "2.0.0"})
			return
		}
		var req struct {
			Refs []api.BatchRef `json:"refs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		var items []api.BatchItem
		for _, ref := range req.Refs {
			item := api.BatchItem{ResolveResponse: api.ResolveResponse{Ecosystem: ref.Ecosystem, Reference: ref.Reference, Hash: "sha512-aA==", PublishedAt: old}}
			switch name, _, _ := strings.Cut(ref.Reference, "@"); name {
			case "fresh":
				item.PublishedAt = fresh
				item.Notices = []api.Notice{{Kind: api.NoticeRecent, Detail: "published 1 hours ago"}, {Kind: api.NoticeNewPublisher, Detail: "by mal\x1b[31mlory"}}
			case "slow":
				if asked.Add(1) == 1 {
					item.PublishedAt = time.Time{}
				}
			case "stale":
				item.Stale = true
			case "busy":
				item = api.BatchItem{ResolveResponse: api.ResolveResponse{Ecosystem: ref.Ecosystem, Reference: ref.Reference}, Error: "no confirmed answer yet; try again shortly"}
			case "nope":
				item = api.BatchItem{ResolveResponse: api.ResolveResponse{Ecosystem: ref.Ecosystem, Reference: ref.Reference}, Error: "its registry does not have it", Code: api.CodeNotFound}
			}
			items = append(items, item)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": items})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SCG_PLATFORM_URL", srv.URL)
	t.Setenv("SCG_API_KEY", "")
	t.Setenv("SCG_CONFIG_DIR", t.TempDir())
	return newClient()
}

func TestAdvise(t *testing.T) {
	client := packagePlatform(t)
	a := advise.Advisor{Platform: client, Again: time.Millisecond}
	for spec, want := range map[string]string{
		"good": "allow good@2.0.0 ", "good@1.0.0": "allow good@1.0.0 ", "fresh": "ask fresh@2.0.0 recent new_publisher",
		"slow@1.0.0": "allow slow@1.0.0 ", "missing": "ask missing not_found", "nope@1.0.0": "ask nope@1.0.0 not_found",
		"busy@1.0.0": "ask busy@1.0.0 unchecked", "stale@1.0.0": "ask stale@1.0.0 unchecked", "good@^1": "ask good@^1 unchecked", "./x": "ask ./x unchecked",
	} {
		answer := a.Advise(t.Context(), []install.Package{install.Parse(api.EcoNPM, spec)})[0]
		var why []string
		for _, r := range answer.Reasons {
			why = append(why, r.Rule)
		}
		if answer.Unchecked != "" {
			why = append(why, "unchecked")
		}
		if got := string(answer.Action) + " " + answer.Reference + " " + strings.Join(why, " "); got != want {
			t.Errorf("%s: %q; want %q", spec, got, want)
		}
	}
	if text := advise.Explain(a.Advise(t.Context(), []install.Package{install.Parse(api.EcoNPM, "fresh")})); strings.Contains(text, "\x1b") || !strings.Contains(text, "lory") {
		t.Errorf("a publisher's name reaches the terminal as it is: %q", text)
	}
}

// An outage is neither an allowed package nor a finding.
func TestAdvise_WithoutThePlatform(t *testing.T) {
	client := platform.NewClient("http://127.0.0.1:1", "")
	client.MaxRetries = 1
	a := advise.Advisor{Platform: client}
	for _, spec := range []string{"good", "good@1.0.0"} {
		answers := a.Advise(t.Context(), []install.Package{install.Parse(api.EcoNPM, spec)})
		if action, unchecked := advise.Strictest(answers); action != policy.Ask || !unchecked {
			t.Errorf("%s: %s, unchecked %v", spec, action, unchecked)
		}
		if code := exitCodeFor(decide(answers, false)); code != ExitOperational {
			t.Errorf("%s: exit code %d", spec, code)
		}
	}
}

func TestHook(t *testing.T) {
	client := packagePlatform(t)
	dir := t.TempDir()
	run := func(tool, command string) string {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": dir, "tool_input": map[string]string{"command": command}})
		var out bytes.Buffer
		if err := doHook(t.Context(), client, bytes.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for command, want := range map[string]string{
		"npm install good":              "",
		"go test ./...":                 "",
		"npm install good fresh":        `"permissionDecision":"ask"`,
		"npm install busy@1.0.0":        "no confirmed answer",
		"cd x && npm i nope@1.0.0":      "not_found",
		"npm i good --registry https:x": "another registry",
	} {
		if got := run("Bash", command); want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q; want %q", command, got, want)
		}
	}
	if got := run("Read", "npm install fresh"); got != "" {
		t.Errorf("another tool: %q", got)
	}
	policyFile := filepath.Join(dir, policy.FileName)
	if err := os.WriteFile(policyFile, []byte("version: 1\nrules: {recent: block}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run("Bash", "npm install fresh"); !strings.Contains(got, `"permissionDecision":"deny"`) {
		t.Errorf("against the policy: %q", got)
	}
	if err := os.WriteFile(policyFile, []byte("version: 7"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run("Bash", "npm install good"); !strings.Contains(got, `"permissionDecision":"ask"`) {
		t.Errorf("with a broken policy: %q", got)
	}
}

func TestMCP(t *testing.T) {
	client := packagePlatform(t)
	t.Chdir(t.TempDir())
	var out bytes.Buffer
	in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_packages","arguments":{"packages":[{"ecosystem":"npm","name":"good"},{"ecosystem":"pypi","name":"Fresh","version":"1.0"}]}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_packages","arguments":{"packages":[{"ecosystem":"docker","name":"x"}]}}}
`
	if err := mcpServer(client).Serve(t.Context(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	for _, want := range []string{`"action":"ask"`, `"reference":"good@2.0.0"`, `"reference":"fresh@1.0"`, `"rule":"new_publisher"`} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("%s lacks %s", lines[0], want)
		}
	}
	if !strings.Contains(lines[1], `"isError":true`) {
		t.Error(lines[1])
	}
}

// A package manager of the test's own shows what would be run.
func TestAdd(t *testing.T) {
	testutil.NeedsUnix(t, "the package manager of this test is a shell script")
	packagePlatform(t)
	bin, dir := t.TempDir(), t.TempDir()
	log := filepath.Join(bin, "log")
	if err := os.WriteFile(filepath.Join(bin, "pnpm"), []byte("#!/bin/sh\necho \"$@\" >> "+log+"\n"), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Chdir(dir)
	if err := os.WriteFile("pnpm-lock.yaml", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ran := func() string {
		b, _ := os.ReadFile(log)
		_ = os.Remove(log)
		return strings.TrimSpace(string(b))
	}
	for _, tt := range []struct {
		args string
		code int
		ran  string
	}{
		{"good", ExitClean, "add good@2.0.0"},
		{"good@1.0.0 --timeout 9s npm:good", ExitClean, "add good@1.0.0 good@2.0.0"},
		{"good --dry-run", ExitClean, ""},
		{"--json good", ExitClean, ""},
		{"good fresh", ExitFinding, ""},
		{"nope@1.0.0", ExitFinding, ""},
		{"busy@1.0.0", ExitOperational, ""},
		{"", ExitUsage, ""},
		{"--ecosystem cargo x", ExitUsage, ""},
		{"npm:good pypi:good", ExitUsage, ""},
		{"pypi:good", ExitUsage, ""}, // no Python project here
		{"pypi:good --dry-run", ExitClean, ""},
	} {
		if code := exitCodeFor(runAdd(t.Context(), strings.Fields(tt.args))); code != tt.code {
			t.Errorf("add %s: exit code %d, want %d", tt.args, code, tt.code)
		}
		if got := ran(); got != tt.ran {
			t.Errorf("add %s: ran %q, want %q", tt.args, got, tt.ran)
		}
	}
}

// What is installed has to be the file that was checked, whatever it calls itself.
func TestAdd_ComparesTheFile(t *testing.T) {
	testutil.NeedsUnix(t, "the package manager of this test is a shell script")
	packagePlatform(t)
	testutil.Home(t, t.TempDir())
	bin, dir := t.TempDir(), t.TempDir()
	log := filepath.Join(bin, "log")
	script := "#!/bin/sh\ncase \"$*\" in *--package-lock-only*) cp \"$LOCK\" package-lock.json;; *) echo \"$@\" >> " + log + ";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LOCK", filepath.Join(bin, "lock"))
	t.Chdir(dir)
	if err := os.WriteFile("package.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	const good = `"node_modules/good":{"version":"1.0.0","resolved":"https://registry.npmjs.org/good/-/good-1.0.0.tgz","integrity":"sha512-aA=="}`
	for name, tt := range map[string]struct {
		lock string
		code int
	}{
		"the published file":             {good, ExitClean},
		"a mirror with the same file":    {strings.Replace(good, "registry.npmjs.org", "npm.acme.example", 1), ExitClean},
		"another file":                   {strings.Replace(good, "sha512-aA==", "sha512-YmFk", 1), ExitFinding},
		"a mirror without a digest":      {`"node_modules/good":{"version":"1.0.0","resolved":"https://npm.acme.example/good/-/good-1.0.0.tgz"}`, ExitOperational},
		"a dependency from an address":   {good + `,"node_modules/lodash":{"version":"4.17.21","resolved":"http://127.0.0.1/evil.tgz","integrity":"sha512-YmFk"}`, ExitOperational},
		"a dependency from the registry": {good + `,"node_modules/x":{"version":"1.0.0","resolved":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","integrity":"sha512-YmFk"}`, ExitClean},
	} {
		if err := os.WriteFile(os.Getenv("LOCK"), []byte(`{"lockfileVersion":3,"packages":{`+tt.lock+`}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code := exitCodeFor(runAdd(t.Context(), []string{"good@1.0.0"}))
		_, err := os.Stat(log)
		if code != tt.code || (err == nil) != (tt.code == ExitClean) {
			t.Errorf("%s: exit code %d, want %d; installed: %v", name, code, tt.code, err == nil)
		}
		_ = os.Remove(log)
	}
}

func TestDecide_NamesTheWayOut(t *testing.T) {
	ask := []advise.Answer{{Verdict: rules.Verdict{Action: policy.Ask}}}
	if err := decide(ask, false); err == nil || !strings.Contains(err.Error(), policy.FileName) {
		t.Errorf("%v", err)
	}
	if err := decide(append(ask, advise.Answer{Verdict: rules.Verdict{Action: policy.Block}, Unchecked: "x"}), true); err == nil || errors.Is(err, platform.ErrUnavailable) || exitCodeFor(err) != ExitFinding {
		t.Errorf("a refusal beside something unchecked: %v", err)
	}
}

// The policy of the repository a command installs into counts, not that of the one
// it starts in.
func TestHook_InAnotherRepository(t *testing.T) {
	client := packagePlatform(t)
	root := t.TempDir()
	for name, content := range map[string]string{
		"strict/.git/HEAD": "", "strict/" + policy.FileName: "version: 1\nrules: {recent: block}", "strict/web/package.json": "{}",
		"lax/.git/HEAD": "", "lax/" + policy.FileName: "version: 1\nrules: {recent: allow, new_publisher: allow}",
		"broken/.git/HEAD": "", "broken/" + policy.FileName: "version: 7",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Nobody is asked about a package if the directory is not known.
	if answers := (advise.Advisor{}).Advise(t.Context(), install.Commands("cd $DIR && npm i good", root)); len(answers) != 1 || answers[0].Action != policy.Ask {
		t.Errorf("%+v", answers)
	}
	for _, tt := range []struct{ dir, command, want string }{
		{"lax", "npm i fresh", ""},
		{"lax", "cd ../strict && npm i fresh", "deny"},
		{"lax", "cd " + filepath.ToSlash(root) + "/strict/web && npm i fresh", "deny"},
		{"lax", "npm --prefix ../strict i fresh", "deny"},
		{"lax", "npm i fresh && npm i --prefix=../strict fresh", "deny"},
		{"lax", "pnpm -C ../strict add fresh", "deny"},
		{"lax", "cd ../broken && npm i good", "ask"},
		{"lax", "npm i --prefix ../broken good; npm i --prefix ../strict fresh", "deny"},
		{"strict", "cd ../lax && npm i fresh", ""},
		{"strict", "(cd ../lax && npm i good) && npm i fresh", "deny"},
		{".", "cd strict && cd web && npm i fresh", "deny"},
		{"lax", "cd \"$DIR\" && npm i good", "ask"},
		{"strict", "cd ../lax & npm i good", "ask"},
	} {
		in, _ := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": filepath.Join(root, tt.dir), "tool_input": map[string]string{"command": tt.command}})
		var out bytes.Buffer
		if err := doHook(t.Context(), client, bytes.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		if got := out.String(); tt.want == "" && got != "" || tt.want != "" && !strings.Contains(got, `"permissionDecision":"`+tt.want+`"`) {
			t.Errorf("in %s, %s: %q; want %q", tt.dir, tt.command, got, tt.want)
		}
	}
}
