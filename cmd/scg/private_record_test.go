package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
)

// A record says how many private packages it does not name, and names them only if
// somebody wants that.
func TestRecord_PrivatePackages(t *testing.T) {
	a := newAcme(t)
	a.write("requirements.txt", "acme-lib==1.0\nhttpx==0.28.1\n")
	a.wants(ExitClean, "", "init")

	a.wants(ExitClean, "1 private package of the lockfile is not named", "check", "--record-file", "r.json")
	got := a.sent[0]
	lock, _ := fileDigest("scg.lock")
	if got.Result != record.ResultPassed || got.LockfileSHA256 != lock || len(got.Entries) != 2 || len(got.Problems) != 0 {
		t.Errorf("%+v", got)
	}
	if want := []string{"1 private package of the lockfile is not named: 1 verified, 0 changed, 0 not verified.", "1 declaration that is not covered is not named: any of them can contain a private name."}; !slices.Equal(got.Unnamed, want) {
		t.Errorf("%q", got.Unnamed)
	}
	var shown bytes.Buffer
	if err := verifyRecord("r.json", &shown); err != nil || !strings.Contains(shown.String(), got.Unnamed[0]) {
		t.Errorf("%v\n%s", err, shown.String())
	}

	// What is wrong with them is said, also without their names.
	a.digest = "sha512-ZXZpbA=="
	a.lock(acmeUI, strings.ReplaceAll(acmeOld, "old", "new"), leftPad)
	a.wants(ExitFinding, "CRITICAL DRIFT", "check", "--record")
	got = a.sent[1]
	if got.Result != record.ResultFailed || len(got.Undeclared) != 0 || len(got.Unnamed) != 3 || !strings.Contains(got.Unnamed[0], "1 changed") || !strings.HasPrefix(got.Unnamed[1], "1 difference") {
		t.Errorf("%+v", got)
	}
	a.write(filepath.Join(os.Getenv("HOME"), ".npmrc"), "registry="+a.registry)
	a.lock(acmeUI, leftPad)
	a.wants(ExitOperational, "without credentials", "check", "--record")
	if got = a.sent[2]; got.Result != record.ResultIncomplete || !slices.Contains(got.Problems, "1 of 3 entries of the lockfile could not be confirmed.") || !strings.Contains(got.Unnamed[0], "1 not verified") {
		t.Errorf("%+v", got)
	}
	a.platformHeardNothing()

	a.wants(ExitUsage, "needs --record", "check", "--record-private")
	a.wants(ExitOperational, "without credentials", "check", "--record", "--record-private")
	if got = a.sent[3]; len(got.Entries) != 3 || len(got.Unnamed) != 0 || !strings.Contains(strings.Join(got.NotCovered, " "), "acme-lib") ||
		!slices.ContainsFunc(got.Entries, func(e record.Entry) bool { return e.Reference == "@acme/ui@1.0.0" }) {
		t.Errorf("%+v", got)
	}
}

func TestRecord_OnlyPrivatePackages(t *testing.T) {
	a := newAcme(t)
	a.lock(acmeUI)
	a.wants(ExitClean, "", "init")
	a.wants(ExitOperational, "--record-private names them", "check", "--record")
	a.platformHeardNothing()
	a.wants(ExitClean, "Recorded", "check", "--record", "--record-private")
}

// A pull request that takes the declarations away does not make the names public.
func TestRecord_PackagesNoLongerDeclared(t *testing.T) {
	a := newAcme(t)
	a.lock(acmeUI, acmeOld, leftPad)
	a.write("requirements.txt", "acme-lib==1.0\nAcme_Other>=2\n")
	a.write("Dockerfile", "FROM registry.acme.example/base:$V\n")
	a.wants(ExitClean, "", "init")
	a.write(policy.FileName, "version: 1")
	// Also in another version, or in a form that names it somewhere.
	a.write("requirements.txt", "acme-lib==2.0\nacme-other==3\n-e git+https://git.example/x#egg=acme-x\n")
	a.write("Dockerfile", "FROM registry.acme.example/base:2\nCOPY --from=registry.acme.example/$V x y\n")
	a.lock(strings.ReplaceAll(acmeUI, "1.0.0", "1.1.0"), acmeOld, leftPad)
	a.wants(ExitFinding, "@acme/ui@1.1.0", "check", "--record")
	a.platformHeardNothing()
}

// Nobody knows then which names are private, so nobody is told any.
func TestPrivatePackages_UnreadablePolicy(t *testing.T) {
	a := newAcme(t)
	a.write(".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - {id: tool, uses: 'docker://registry.acme.example/tool:1'}\n")
	a.wants(ExitClean, "", "init")
	declared, _ := os.ReadFile(policy.FileName)
	a.heard = nil
	for name, broken := range map[string]string{"a misspelled word": string(declared) + "privat: []\n", "no YAML": "{", "empty": ""} {
		a.write(policy.FileName, broken)
		a.wants(ExitOperational, "nobody was asked", "check")
		a.wants(ExitOperational, "nobody was asked", "check", "--record", "--record-private")
		a.wants(ExitOperational, "read policy", "init", "--watch")
		a.wants(ExitOperational, "read policy", "audit")
		a.wants(ExitOperational, "read policy", "scope", "--step", "tool")
		a.wants(ExitOperational, "read policy", "watch")
		a.wants(ExitOperational, "read policy", "add", "--dry-run", "npm:@acme/ui")
		if got := a.hook(".", "npm i @acme/ui"); !strings.Contains(got, "read policy") || !strings.Contains(got, `"ask"`) {
			t.Errorf("hook: %s", got)
		}
		var out bytes.Buffer
		call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_packages","arguments":{"packages":[{"ecosystem":"npm","name":"@acme/ui"}]}}}`
		if err := mcpServer(newClient()).Serve(t.Context(), strings.NewReader(call), &out); err != nil || !strings.Contains(out.String(), `"isError":true`) {
			t.Errorf("mcp: %s, %v", out.String(), err)
		}
		if len(a.heard) != 0 {
			t.Errorf("%s: the platform heard %q", name, a.heard)
			a.heard = nil
		}
	}
}

// What the repository a command goes to declares private counts, not the one it
// starts in.
func TestHook_PrivateInAnotherRepository(t *testing.T) {
	a := newAcme(t)
	elsewhere := t.TempDir()
	here, _ := os.Getwd()
	for _, command := range []string{"cd " + filepath.ToSlash(here) + " && npm i @acme/ui left-pad", "npm --prefix " + filepath.ToSlash(here) + " i @acme/ui", "npm i left-pad && npm i --prefix=" + filepath.ToSlash(here) + " @acme/ui"} {
		if got := a.hook(elsewhere, command); !strings.Contains(got, "declared private") {
			t.Errorf("%s: %s", command, got)
		}
	}
	a.write("web/package.json", "{}")
	a.write(".git/HEAD", "")
	if got := a.hook(filepath.Dir(here), "cd "+filepath.Base(here)+" && cd web && npm i @acme/ui"); !strings.Contains(got, "declared private") {
		t.Errorf("relative: %s", got)
	}
	// Where it cannot tell the directory it asks, also about what would be fine here.
	t.Setenv("DIR", here)
	for _, command := range []string{"cd \"$DIR\" && npm i @acme/ui", "cd " + here + " & npm i @acme/ui", "npm i --prefix $DIR @acme/ui", "cd - && npx @acme/ui"} {
		a.heard = nil
		if got := a.hook(elsewhere, command); !strings.Contains(got, `"ask"`) || !strings.Contains(got, "which policy applies") {
			t.Errorf("%s: %s", command, got)
		}
		if slices.ContainsFunc(a.heard, func(s string) bool { return strings.Contains(s, "acme") }) {
			t.Errorf("%s: the platform heard %q", command, a.heard)
		}
	}
	a.hook(here, "npm i left-pad")
	a.platformHeardNothing()
}

func (a *acme) hook(dir, command string) string {
	a.t.Helper()
	in, _ := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": dir, "tool_input": map[string]string{"command": command}})
	var out bytes.Buffer
	if err := doHook(a.t.Context(), newClient(), bytes.NewReader(in), &out); err != nil {
		a.t.Error(err)
	}
	return out.String()
}

// A declaration that only may contain a private name does not make the public package
// of that name private.
func TestPrivatePackages_PublicOneAlsoWithoutVersion(t *testing.T) {
	a := newAcme(t)
	a.write("requirements.txt", "httpx==0.28.1\n")
	a.write("requirements-dev.txt", "httpx>=0.28\n")
	a.wants(ExitClean, "", "init")
	a.wants(ExitClean, "", "check", "--record")
	if got := a.sent[0]; !slices.ContainsFunc(got.Entries, func(e record.Entry) bool { return e.Reference == "httpx@0.28.1" }) || len(got.NotCovered) != 0 || !strings.Contains(strings.Join(got.Unnamed, " "), "1 declaration") {
		t.Errorf("%+v", got)
	}
	a.platformHeardNothing()
}

// The text of a lock file can have a private name anywhere, also after a pull request
// took the declaration away.
func TestRecord_LockFileText(t *testing.T) {
	a := newAcme(t)
	a.wants(ExitClean, "", "init")
	a.write(policy.FileName, "version: 1")
	for entry, want := range map[string]string{
		`"node_modules/ui":{"name":"@acme/ui","version":"1.0.0"}`:                    "matters since @acme/ui is recorded as private",
		`"node_modules/x/node_modules/@acme/ui":{"version":"1.0.0","inBundle":true}`: "matters since @acme/ui is recorded as private",
		`"node_modules/@acme/ui/":{"version":"1.0.0"}`:                               "@acme/ui/@1.0.0",
		`"node_modules/@acme%2fui":{"version":"1.0.0"}`:                              "@acme%2fui@1.0.0",
		`"node_modules/@acme/ui":{"version":"1.0.0","integrity":"sha512-ZXZpbA=="}`:  "another file than published",
	} {
		a.sent = nil
		a.lock(acmeUI, leftPad, entry)
		if strings.HasPrefix(entry, `"node_modules/@acme/ui":`) {
			a.lock(leftPad, entry)
		}
		out, code := a.run("check", "--record")
		if code != ExitFinding || !strings.Contains(out, want) || strings.Contains(out, "declares private packages") {
			t.Errorf("%s: exit code %d:\n%s", entry, code, out)
		}
		if len(a.sent) != 1 || !strings.Contains(strings.Join(a.sent[0].Unnamed, " "), "between project and lockfile") {
			t.Errorf("%s: %+v", entry, a.sent)
		}
	}
	a.platformHeardNothing()
}
