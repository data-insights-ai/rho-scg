package parser

import (
	"strings"
	"testing"
)

const (
	digest = `"integrity":"sha512-aA=="`
	file   = `"resolved":"https://npm.acme.example/a/-/a-1.0.0.tgz"`
)

// unclear says what is unclear in a lock file: "", "always", or "names" if only the
// names differ or it is bundled.
func unclear(t *testing.T, name, content string) string {
	t.Helper()
	wf, err := ForFile(name).Parse(name, []byte(content))
	if err != nil {
		t.Fatalf("%s: %v", content, err)
	}
	got := ""
	for _, e := range wf.Unclear {
		if e.Name == "" {
			return "always"
		}
		got = "names"
	}
	return got
}

func TestNPMForms(t *testing.T) {
	const at = `"node_modules/@acme/a":`
	for entry, want := range map[string]string{
		at + `{"version":"1.0.0",` + file + `,` + digest + `,"license":"MIT","dev":true,"engines":{"node":">=1"}}`: "",
		at + `{"version":"1.0.0",` + digest + `}`:                                "",
		at + `{"version":"1.0.0",` + file + `}`:                                  "",
		at + `{"name":"@acme/a","version":"1.0.0",` + file + `}`:                 "",
		at + `{"version":"1.0.0","resolved":"git+ssh://git@host/x.git#abc"}`:     "",
		at + `{"version":"1.0.0","resolved":"file:../a.tgz",` + digest + `}`:     "",
		at + `{"resolved":"packages/a","link":true}`:                             "",
		`"packages/a":{"name":"@acme/a","version":"1.0.0","packageManager":"x"}`: "",
		`"":{"name":"x"}`: "",
		`"packages/x/node_modules/b/node_modules/@acme/a":{"version":"1.0.0",` + file + `}`: "",

		at + `{"name":"left-pad","version":"1.0.0",` + file + `}`: "names",
		at + `{"version":"1.0.0","inBundle":true}`:                "names",

		at + `{"version":"1.0.0",` + file + `,"from":"x"}`:                                               "always",
		at + `{"version":"1.0.0","Resolved":"x"}`:                                                        "always",
		at + `{"version":"https://evil.example/a.tgz",` + file + `}`:                                     "always",
		at + `{"version":"npm:evil@1.0.0",` + file + `}`:                                                 "always",
		at + `{` + file + `}`:                                                                            "always",
		at + `{"version":"^1.0.0",` + file + `}`:                                                         "always",
		at + `{"version":"1.0.0","resolved":"evil/a",` + digest + `}`:                                    "always",
		at + `{"version":"1.0.0","resolved":"git@host:x/a.git"}`:                                         "always",
		at + `{"version":"1.0.0","resolved":"git+ssh://git@host/x.git#abc",` + digest + `}`:              "always",
		at + `{"version":"1.0.0","resolved":"https://github.com/evil/a",` + digest + `}`:                 "always",
		at + `{"version":"1.0.0","resolved":"https://www.gitlab.com/evil/a.tgz",` + digest + `}`:         "always",
		at + `{"version":"1.0.0","resolved":"https://gitlab.com/api/v4/x/-/a-1.0.0.tgz",` + digest + `}`: "",
		at + `{"version":"1.0.0","resolved":"file:evil",` + digest + `}`:                                 "always",
		at + `{"version":"1.0.0","resolved":"file://evil/a.tgz"}`:                                        "always",
		at + `{"version":"1.0.0",` + file + `,"integrity":"sha512-aA== !"}`:                              "always",
		at + `{"version":"1.0.0",` + file + `,"inBundle":true}`:                                          "always",
		at + `{"resolved":"https://evil.example/a.tgz","link":true}`:                                     "always",
		at + `{"name":"a b","version":"1.0.0",` + file + `}`:                                             "always",
		`"packages/a":{"version":"1.0.0",` + file + `}`:                                                  "always",
		`"Node_modules/@acme/a":{"version":"1.0.0"}`:                                                     "always",
		`"node_modules/@acme/a/":{"version":"1.0.0"}`:                                                    "always",
		`"node_modules/x/../@acme/a":{"version":"1.0.0"}`:                                                "always",
		`"x/../node_modules/@acme/a":{"version":"1.0.0"}`:                                                "always",
		`"node_modules/@acme%2fa":{"version":"1.0.0"}`:                                                   "always",
	} {
		if got := unclear(t, "package-lock.json", `{"lockfileVersion":3,"packages":{`+entry+`}}`); got != want {
			t.Errorf("%s: %q, want %q", entry, got, want)
		}
	}
	for entry, want := range map[string]string{
		`{"version":"1.0.0",` + file + `,` + digest + `,"requires":{"b":"1"},"dev":true}`: "",
		`{"version":"git+ssh://git@host/x.git#abc","from":"git+ssh://git@host/x.git"}`:    "",
		`{"version":"https://npm.acme.example/a.tgz",` + digest + `}`:                     "",
		`{"version":"file:packages/a"}`:                                                   "",
		`{"version":"npm:left-pad@1.0.0",` + file + `}`:                                   "names",
		`{"version":"1.0.0","bundled":true}`:                                              "names",
		`{"version":"https://evil.example/a.tgz",` + file + `}`:                           "always",
		`{"version":"npm:left-pad@https://evil.example/a.tgz"}`:                           "always",
		`{"version":"1.0.0",` + file + `,"from":"https://evil.example/a.tgz"}`:            "always",
		`{"version":"1.0.0",` + file + `,"link":true}`:                                    "always",
		`{"version":"latest"}`:                                                            "always",
	} {
		if got := unclear(t, "package-lock.json", `{"lockfileVersion":1,"dependencies":{"@acme/a":`+entry+`}}`); got != want {
			t.Errorf("version 1: %s: %q, want %q", entry, got, want)
		}
	}
}

func TestPNPMForms(t *testing.T) {
	const tgz = "https://npm.acme.example/a.tgz"
	for entry, want := range map[string]string{
		"'@acme/a@1.0.0': {resolution: {integrity: sha512-aA==}, engines: {node: '>=1'}}":                                                      "",
		"'/@acme/a@1.0.0(b@2.0.0)': {resolution: {integrity: sha512-aA==, tarball: " + tgz + "}}":                                              "",
		"'@acme/a@1.0.0': {resolution: {tarball: " + tgz + "}}":                                                                                "",
		"'@acme/a@" + tgz + "': {resolution: {tarball: " + tgz + "}, version: 1.0.0}":                                                          "",
		"'@npm.acme.example/a.tgz': {resolution: {tarball: " + tgz + "}, name: '@acme/a', version: 1.0.0}":                                     "",
		"'@acme/a@file:a': {resolution: {directory: a, type: directory}}":                                                                      "",
		"'file:a': {resolution: {directory: a, type: directory}, name: '@acme/a'}":                                                             "",
		"'x@https://codeload.github.com/x/x/tar.gz/abc': {resolution: {gitHosted: true, tarball: https://codeload.github.com/x/x/tar.gz/abc}}": "",
		"'x@git+https://host/x.git#abc': {resolution: {commit: abc, repo: https://host/x.git, type: git}}":                                     "",
		"host/x/abc: {resolution: {commit: abc, repo: https://host/x.git, type: git}, name: x}":                                                "",

		"'@acme/a@1.0.0': {resolution: {tarball: " + tgz + ", repo: https://evil.example/x, commit: abc, type: git}}":  "always",
		"'@acme/a@1.0.0': {resolution: {tarball: " + tgz + ", path: x}}":                                               "always",
		"'@acme/a@1.0.0': {resolution: {integrity: sha512-aA==, type: git}}":                                           "always",
		"'@acme/a@1.0.0': {resolution: {tarball: 'file:a.tgz'}}":                                                       "always",
		"'@acme/a@1.0.0': {resolution: {commit: abc, repo: https://host/x.git, type: git}}":                            "always",
		"'@acme/a@1.0.0': {resolution: {tarball: https://codeload.github.com/x/x/tar.gz/abc, integrity: sha512-aA==}}": "always",
		"'@acme/a@1.0.0': {resolution: {tarball: 1}}":                                                                  "always",
		"'@acme/a@1.0.0': {resolution: {}}":                                                                            "always",
		"'@acme/a@1.0.0': {resolution: {integrity: sha512-aA==}, id: x}":                                               "always",
		"'@acme/a@1.0.0': {resolution: {integrity: sha512-aA==}, name: evil}":                                          "always",
		"'@acme/a@1.0.0': {resolution: {integrity: sha512-aA==}, version: 2.0.0}":                                      "always",
		"'@acme/a@npm:evil@1.0.0': {resolution: {integrity: sha512-aA==}}":                                             "always",
		"'@acme/a@" + tgz + "': {resolution: {tarball: https://evil.example/a.tgz}}":                                   "always",
		"'@npm.acme.example/a.tgz': {resolution: {tarball: " + tgz + "}}":                                              "always",
		"'@npm.acme.example/a.tgz': {resolution: {tarball: https://evil.example/a.tgz}, name: '@acme/a'}":              "always",
		"/@acme/a/1.0.0: {resolution: {integrity: sha512-aA==}}":                                                       "always",
		"/@acme/a/1.0.0: {resolution: {integrity: sha512-aA==}, name: '@acme/a', version: 1.0.0}":                      "always",
	} {
		if got := unclear(t, "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  "+entry+"\n"); got != want {
			t.Errorf("%s: %q, want %q", entry, got, want)
		}
	}
	for text, want := range map[string]string{
		"importers: {.: {dependencies: {'@acme/a': {specifier: ^1, version: 1.0.0(b@2.0.0)}}}}": "",
		"importers: {.: {devDependencies: {'@acme/a': {specifier: ^1, version: 'link:../a'}}}}": "",
		"dependencies: {x: {specifier: x, version: host/x/abc}}":                                "",
		"importers: {.: {dependencies: {'@acme/a': {specifier: ^1, version: left-pad@1.0.0}}}}": "names",
		"snapshots: {b@1.0.0: {optionalDependencies: {'@acme/a': left-pad@1.0.0}}}":             "names",
		"dependencies: {'@acme/a': {specifier: x, version: host/x/abc}}":                        "names",
		"importers: {.: {dependencies: {'@acme/a': {specifier: ^1}}}}":                          "always",
		"importers: {.: {dependencies: [x]}}":                                                   "always",
	} {
		content := "packages:\n  host/x/abc: {resolution: {commit: abc, repo: https://host/x.git, type: git}, name: x}\n" + text + "\n"
		if got := unclear(t, "pnpm-lock.yaml", content); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

// The name of a package whose key is an address is in a field.
func TestPNPMForms_NameOfAnAddress(t *testing.T) {
	wf, err := NewPNPMLockParser().Parse("pnpm-lock.yaml", []byte("packages:\n  '@npm.acme.example/@acme/a.tgz': {resolution: {integrity: sha512-aA==, tarball: https://npm.acme.example/@acme/a.tgz}, name: '@acme/a', version: 1.0.0}\n"))
	if err != nil || len(wf.Unsupported) != 1 {
		t.Fatalf("%+v, %v", wf, err)
	}
	if u := wf.Unsupported[0]; u.Name != "@acme/a" || u.Version != "1.0.0" || !strings.HasSuffix(u.File, "/@acme/a.tgz") {
		t.Errorf("%+v", u)
	}
}
