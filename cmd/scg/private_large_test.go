package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/policy"
)

// Whoever opens a pull request writes the policy, the lock file and the
// requirements. None of them may keep a check busy.
func TestCheck_LargePullRequests(t *testing.T) {
	if raceDetector {
		t.Skip("ten times slower with the race detector, so the time says nothing")
	}
	a := newAcme(t)
	a.write(policy.FileName, "version: 1")
	a.lock(leftPad)
	a.wants(ExitClean, "", "init")
	const n = 100_000
	list := func(format string) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, format, i)
		}
		return out.String()
	}
	npm := "version: 1\nprivate: [{package: 'npm:@acme/*', registry: 'https://npm.acme.example/'}]\n"
	for name, tt := range map[string]struct{ policy, lock, requirements string }{
		"empty entries":           {npm, list(`"node_modules/a%d":{},`), ""},
		"private ones from npmjs": {npm, list(`"node_modules/@acme/a%d":{"version":"1.0.0","resolved":"https://registry.npmjs.org/x.tgz","integrity":"sha512-aA=="},`), ""},
		"without a digest":        {npm, list(`"node_modules/@acme/a%d":{"version":"1.0.0","resolved":"https://evil.example/x.tgz"},`), ""},
		"private requirements":    {"version: 1\nprivate: [{package: 'pypi:a*'}]\n", "", list("a%d==1\n")},
	} {
		a.write(policy.FileName, tt.policy)
		a.write("requirements.txt", tt.requirements)
		a.lock(tt.lock + leftPad)
		start := time.Now()
		_, code := a.run("check", "--timeout", "60s")
		took := time.Since(start)
		t.Logf("%s: %s", name, took.Round(time.Millisecond))
		if code != ExitFinding || took > 20*time.Second {
			t.Errorf("%s: exit code %d after %s", name, code, took)
		}
	}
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
			if out, code := a.run(command); code != ExitFinding || !strings.Contains(out, "not clear which package it is") || strings.Contains(out, "another file than") {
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

// Without private packages the lockfile says nothing scope needs.
func TestScope_InvalidLockfile(t *testing.T) {
	a := newAcme(t)
	a.write(".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - {id: tool, uses: 'docker://alpine:3'}\n")
	declared, _ := os.ReadFile(policy.FileName)
	a.wants(ExitClean, "", "init")
	signed, _ := os.ReadFile("scg.lock")
	a.write("scg.lock", "{}")
	a.wants(ExitFinding, "invalid lockfile", "scope", "--step", "tool")
	a.write(policy.FileName, "version: 1")
	a.wants(ExitFinding, "invalid lockfile", "scope", "--step", "tool")
	_ = os.Remove("scg.private.lock")
	a.wants(ExitClean, "Tool: alpine:3", "scope", "--step", "tool")
	a.write("scg.lock", string(signed))
	a.wants(ExitFinding, "is missing", "scope", "--step", "tool")
	a.write(policy.FileName, string(declared))
	a.wants(ExitFinding, "is missing", "scope", "--step", "tool")
}
