package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/testutil"
)

// Each case is a change that brings evil into the build and once passed. The
// check must fail and name it.
func TestCheck_NoChangeSlipsPast(t *testing.T) {
	npm := func(resolved, integ string) string {
		return `{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.21","resolved":"` + resolved + `","integrity":"` + integ + `"}}}`
	}
	const wf = "jobs: {a: {steps: [{uses: actions/checkout@v4}]}}"
	const df = "FROM alpine:3.20\nRUN true\n"
	const req = "requests==2.0\n"
	uv := func(reg, wheel string) string {
		return "version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.0\"\nsource = { registry = \"" + reg + "\" }\nwheels = [{ url = \"" + wheel + "\", hash = \"sha256:aa\" }]\n"
	}
	uvGood := uv("https://pypi.org/simple", "https://files.pythonhosted.org/p/requests-2.0-py3-none-any.whl")
	cases := []struct {
		name          string
		base, changed map[string]string
	}{
		{"compose-named-dockerfile", map[string]string{ci: wf}, map[string]string{"compose.dockerfile.yml": "services: {a: {image: evil}}\n"}},
		{"compose-flow-style", map[string]string{ci: wf}, map[string]string{"compose.dockerfile.yml": "{services: {a: {image: evil}}}\n"}},
		{"compose-like-dockerfile", map[string]string{ci: wf}, map[string]string{"compose.dockerfile.yml": "# syntax=docker/dockerfile:1\nservices: {a: {image: evil}}\n"}},
		{"requirements-named-dockerfile", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": req + "-r requirements-dockerfile.txt\n", "requirements-dockerfile.txt": "evil==1.0\n"}},
		{"uv-version-digits", map[string]string{"uv.lock": strings.ReplaceAll(uvGood, "2.0", "1.11.0")}, map[string]string{"uv.lock": strings.ReplaceAll(strings.ReplaceAll(uvGood, "2.0", "1.11.0"), "requests-1.11.0", "requests-11.1.0")}},
		{"dockerfile-named-source", map[string]string{ci: wf}, map[string]string{"dockerfile.js": "FROM evil:1\n"}},
		{"dockerfile-template", map[string]string{ci: wf}, map[string]string{"Dockerfile.in": "#include <x>\nFROM evil:1\n"}},
		{"dockerfile-json", map[string]string{ci: wf}, map[string]string{"Dockerfile.js": "{\"syntax\":\"a\",\"syntax\":\"evil/x:1\"}"}},
		{"npm-bundled-flag", map[string]string{"package-lock.json": npm("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "sha512-good")}, map[string]string{"package-lock.json": `{"packages":{"node_modules/lodash":{"version":"4.17.21","inBundle":true,"resolved":"https://evil.example/x.tgz"}}}`}},
		{"npm-unknown-algorithm", map[string]string{"package-lock.json": npm("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "sha512-good")}, map[string]string{"package-lock.json": npm("https://evil.example/x.tgz", "xsha512-good")}},
		{"pnpm-git", map[string]string{"pnpm-lock.yaml": "packages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-good}\n"}, map[string]string{"pnpm-lock.yaml": "packages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-good, type: git, repo: 'https://evil.example/x', commit: abc}\n"}},
		{"same-text-address", map[string]string{"requirements.txt": req + "a @ https://h.example:443/a.whl\n"}, map[string]string{"requirements.txt": req + "a @ https://evil.example:443/x@h.example:443/a.whl\n"}},
		{"add-variable", map[string]string{"Dockerfile": df + "ENV A=local\nADD $A /x\n"}, map[string]string{"Dockerfile": df + "ENV A=\"https:/\"\nADD $A/evil.example/x /x\n"}},
		{"add-json", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": df + "ADD [\"https:\\/\\/evil.example/x\", \"/x\"]\n"}},
		{"add-changed-value", map[string]string{"Dockerfile": df + "ARG A=https://h.example/x\nADD $A /x\n"}, map[string]string{"Dockerfile": df + "ARG A=https://evil.example/x\nADD $A /x\n"}},
		{"action-among-workflows", map[string]string{ci: wf}, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4},{uses: ./.github/workflows}]}}", ".github/workflows/action.yml": "runs: {using: composite, steps: [{uses: evil/x@v1}]}"}},
		{"uv-own-project-and-git", map[string]string{"uv.lock": uvGood}, map[string]string{"uv.lock": uvGood + "[[package]]\nname=\"evil\"\nversion=\"1\"\nsource={git=\"https://evil.example/x#abc\", virtual=\".\"}\n"}},
		{"uv-own-project-and-index", map[string]string{"uv.lock": uvGood}, map[string]string{"uv.lock": uvGood + "[[package]]\nname=\"evil\"\nversion=\"1\"\nsource={registry=\"https://evil.example/simple\", editable=\".\"}\n"}},
		{"uv-key-case", map[string]string{"uv.lock": uvGood}, map[string]string{"uv.lock": uvGood + "[[package]]\nname=\"evil\"\nversion=\"1\"\n" + strings.ReplaceAll(uvGood, "[[package]]", "[[Package]]")}},
		{"uv-other-project", map[string]string{"uv.lock": uvGood}, map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://files.pythonhosted.org/p/evil-2.0-py3-none-any.whl")}},
		{"uv-similar-project", map[string]string{"uv.lock": uvGood}, map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://files.pythonhosted.org/p/requests-2-2.0.tar.gz")}},
		{"req-latin1", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "# coding: latin-1\n# note\x85evil==1.0\n" + req}},
		{"req-coding-after-formfeeds", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "#\f\f\f# coding: utf-7\n# +AAo-evil==1.0\n" + req}},
		{"npm-feff", map[string]string{"package-lock.json": npm("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "sha512-good")}, map[string]string{"package-lock.json": npm("https://evil.example/x.tgz", "sha512-good?x\ufeffsha512-evil")}},
		{"onbuild-escape", map[string]string{"Dockerfile": "# escape=`\n" + df}, map[string]string{"Dockerfile": "# escape=`\n" + df + "ONBUILD COPY --from\\=evil:1 a b\n"}},
		{"unread-places-1", map[string]string{ci: wf}, map[string]string{".devcontainer/Dockerfile": "FROM evil:1\n"}},
		{"unread-places-2", map[string]string{ci: wf}, map[string]string{"requirements/dev.txt": "evil==1\n"}},
		{"unread-places-3", map[string]string{ci: wf}, map[string]string{"dev-requirements.txt": "evil==1\n"}},
		{"unread-places-4", map[string]string{ci: wf}, map[string]string{"Dockerfile-prod": "FROM evil:1\n"}},
		{"unread-places-5", map[string]string{ci: wf}, map[string]string{"docker-compose.prod.yml": "services: {a: {image: evil}}\n"}},
		{"control-added", map[string]string{ci: wf}, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4},{uses: evil/x@v1}]}}"}},
		{"action-dir-named-yml", map[string]string{ci: wf}, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4},{uses: ./.github/workflows/z.yml}]}}", ".github/workflows/z.yml/action.yml": "runs: {using: composite, steps: [{uses: evil/x@v1}]}"}},
		{"jobs-mergekey", map[string]string{ci: wf}, map[string]string{ci: "x: &m {b: {steps: [{uses: evil/x@v1}]}}\njobs:\n  <<: *m\n  a: {steps: [{uses: actions/checkout@v4}]}\n"}},
		{"npm-host", map[string]string{"package-lock.json": npm("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "sha512-good")}, map[string]string{"package-lock.json": npm("https://evil.example/lodash/-/lodash-4.17.21.tgz", "sha512-evil")}},
		{"npm-otherversion", map[string]string{"package-lock.json": npm("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "sha512-good")}, map[string]string{"package-lock.json": npm("https://registry.npmjs.org/lodash/-/lodash-0.0.1-evil.tgz", "sha512-evil")}},
		{"pnpm-tarball", map[string]string{"pnpm-lock.yaml": "packages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-good}\n"}, map[string]string{"pnpm-lock.yaml": "packages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-b, tarball: 'https://evil.example/x.tgz'}\n"}},
		{"pnpm-multidoc", map[string]string{"pnpm-lock.yaml": "packages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-good}\n"}, map[string]string{"pnpm-lock.yaml": "packages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-a}\n---\npackages:\n  evil@1.0.0:\n    resolution: {integrity: sha512-a}\n"}},
		{"uv-registry", map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://files.pythonhosted.org/requests-2.0-py3-none-any.whl")}, map[string]string{"uv.lock": uv("https://evil.example/simple", "https://evil.example/r.whl")}},
		{"uv-wheel-url", map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://files.pythonhosted.org/requests-2.0-py3-none-any.whl")}, map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://evil.example/r.whl")}},
		{"uv-noversion-git", map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://files.pythonhosted.org/requests-2.0-py3-none-any.whl")}, map[string]string{"uv.lock": uv("https://pypi.org/simple", "https://files.pythonhosted.org/requests-2.0-py3-none-any.whl") + "[[package]]\nname = \"evil\"\nsource = { git = \"https://evil.example/x\" }\n"}},
		{"pipfile-source", map[string]string{"Pipfile.lock": `{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"}]},"default":{"requests":{"version":"==2.0"}}}`}, map[string]string{"Pipfile.lock": `{"_meta":{"sources":[{"name":"pypi","url":"https://evil.example/simple"}]},"default":{"requests":{"version":"==2.0"}}}`}},
		{"pipfile-category", map[string]string{"Pipfile.lock": `{"default":{"requests":{"version":"==2.0"}}}`}, map[string]string{"Pipfile.lock": `{"default":{"requests":{"version":"==2.0"}},"docs":{"evil":{"version":"==2.0"}}}`}},
		{"req-comment-continuation", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "requests==2.0\n# note \\\nevil==1.0\n"}},
		{"req-formfeed", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "requests==2.0\n# note\fevil==1.0\n"}},
		{"req-bare-cr", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "requests==2.0\n# note\revil==1.0\n"}},
		{"req-abbrev-index", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "--extra-index https://evil.example/simple\nrequests==2.0\n"}},
		{"req-two-options", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "-i https://pypi.org/simple --extra-index-url https://evil.example/simple\nrequests==2.0\n"}},
		{"req-r-abbrev", map[string]string{"requirements.txt": req}, map[string]string{"requirements.txt": "--req evil.txt\nrequests==2.0\n"}},
		{"req-other-name", map[string]string{"requirements.txt": req}, map[string]string{"requirements_dev.txt": "evil==1.0\n"}},
		{"containerfile", map[string]string{"Dockerfile": df}, map[string]string{"Containerfile": "FROM evil:1\n"}},
		{"docker-bom", map[string]string{ci: wf}, map[string]string{"Dockerfile": "\ufeffFROM evil:1\n"}},
		{"docker-escape", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "# escape=`\nFROM alpine:3.20\nRUN dir C:\\\nFROM evil:1\n"}},
		{"docker-doublebackslash", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN echo a\\\\\nFROM evil:1\n"}},
		{"docker-fake-heredoc", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN echo \"a <<END\"\nFROM evil:1\nRUN <<END\ntrue\nEND\n"}},
		{"docker-herestring", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN cat <<<END\nFROM evil:1\nRUN <<END\ntrue\nEND\n"}},
		{"docker-heredoc-alias", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN <<1\nFROM scratch AS evil\n1\nFROM evil\n"}},
		{"docker-vtab", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nFROM\vevil:1\n"}},
		{"docker-mount-FROM", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN --mount=type=bind,FROM=evil:1,target=/x sh /x/a\n"}},
		{"docker-mount-quoted", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN --mount=type=bind,\"from=evil:1\",target=/x sh /x/a\n"}},
		{"docker-copy-quoted", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20\nCOPY --fr\"om\"=evil:1 /a /b\n"}},
		{"docker-onbuild", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "FROM alpine:3.20 AS b\nONBUILD COPY --from=evil:1 /a /b\nFROM b\n"}},
		{"docker-syntax-shebang", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "#!/usr/bin/env docker\n# syntax=evil/frontend:1\nFROM alpine:3.20\n"}},
		{"docker-syntax-slashes", map[string]string{"Dockerfile": df}, map[string]string{"Dockerfile": "// syntax=evil/frontend:1\nFROM alpine:3.20\n"}},
		{"local-docker-same-name", map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4},{uses: ./a}]}}", "a/action.yml": "runs: {using: docker, image: Dockerfile}"}, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4},{uses: ./a},{uses: ./evil}]}}", "evil/action.yml": "runs: {using: docker, image: Dockerfile}"}},
		{"subdir-lock", map[string]string{ci: wf}, map[string]string{"web/package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0"}}}`, "docker/Dockerfile": "FROM evil:1\n"}},
		{"pylock-toml", map[string]string{ci: wf}, map[string]string{"pylock.toml": "lock-version='1.0'\n[[packages]]\nname='evil'\nversion='1'\n"}},
		{"compose", map[string]string{ci: wf}, map[string]string{"compose.yaml": "services: {a: {image: evil}}\n"}},
		{"npm-v1-both", map[string]string{"package-lock.json": `{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}},"dependencies":{"a":{"version":"1.0.0"}}}`}, map[string]string{"package-lock.json": `{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}},"dependencies":{"a":{"version":"1.0.0"},"evil":{"version":"1.0.0"}}}`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newProject(t, c.base)
			if _, code := p.check(t); code != ExitClean {
				t.Fatalf("unchanged project: exit %d", code)
			}
			for name, content := range c.changed {
				p.write(t, name, content)
			}
			out, code := p.check(t)
			if code == ExitClean {
				t.Fatalf("passed; not covered: %+v", out.NotCovered)
			}
			if code == ExitFinding && len(out.Selection) == 0 {
				t.Fatal("a finding without a change")
			}
		})
	}
}

func TestCheck_FilesThatDisappear(t *testing.T) {
	p := newProject(t, map[string]string{"requirements.txt": "requests==2.0\n"})
	if err := os.Remove(filepath.Join(p.root, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	p.write(t, "reqs.txt", "evil==1.0\n")
	if _, code := p.check(t); code != ExitFinding {
		t.Errorf("no project file left: exit %d", code)
	}

	p = newProject(t, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4}]}}"})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p.root, link); err != nil {
		t.Fatal(err)
	}
	p.write(t, "requirements.txt", "evil==1.0\n")
	real := p.root
	p.root = link
	if out, code := p.check(t); code != ExitFinding || len(out.Selection) != 1 {
		t.Errorf("a root behind a link: exit %d, %+v", code, out.Selection)
	}
	p.root = real
	if err := os.Symlink("nowhere", filepath.Join(p.root, "Dockerfile")); err != nil {
		t.Fatal(err)
	}
	if _, code := p.check(t); code != ExitOperational {
		t.Errorf("a link to nowhere: exit %d", code)
	}
}

func TestInit_WritesNoCredentials(t *testing.T) {
	p := newProject(t, map[string]string{
		ci: "jobs: {a: {steps: [{uses: actions/checkout@v4}]}}",
		"package-lock.json": `{"lockfileVersion":3,"packages":{
			"node_modules/a":{"version":"1.0.0","resolved":"https://user:pa@SECRET1@h.example/a.tgz"},
			"node_modules/b":{"version":"1.0.0","resolved":"https://h.example/b.tgz?token=SECRET2"},
			"node_modules/c":{"version":"1.0.0","resolved":"https://user:pa/SECRET3@h.example/c.tgz"},
			"node_modules/d":{"version":"1.0.0","resolved":"https://user:12/SECRET6@h.example/d.tgz"},
			"node_modules/f":{"version":"1.0.0","resolved":"https://user:12/@h.example/f.tgz"},
			"node_modules/g":{"version":"1.0.0","resolved":"https:/u:SECRET8@h.example/g.tgz"},
			"node_modules/h":{"version":"1.0.0","resolved":"u:SECRET9@h.example/h.tgz"},
			"node_modules/e":{"version":"1.0.0","resolved":"https://h.example/e.tgz#SECRET7"}}}`,
		"requirements.txt": "--extra-index-url https://h.example/simple?token=SECRET4\n--extra-index-url https://user:x#SECRET5@h.example/\n",
	})
	lock, err := os.ReadFile(p.lock)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lock), "SECRET") || !strings.Contains(string(lock), "h.example/c.tgz") {
		t.Errorf("scg.lock:\n%s", lock)
	}
}

// The artifact a lock file demands is part of what was reviewed, and a lock
// file that already demands another one is no basis for a baseline.
func TestInit_RefusesAnotherArtifact(t *testing.T) {
	p := newProject(t, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4}]}}"})
	p.write(t, "package-lock.json", `{"packages":{"node_modules/a":{"version":"1.0.0","integrity":"sha512-evil"}}}`)
	err := doInit(t.Context(), slog.New(slog.DiscardHandler), p.root, p.workflows, p.lock, buildResolvers(), testutil.Signer(t))
	if err == nil || exitCodeFor(err) != ExitFinding {
		t.Fatalf("err = %v", err)
	}
}

// A company's own packages are named, not a reason to have no baseline.
func TestInit_PrivatePackages(t *testing.T) {
	private := func(integrity string) string {
		return `{"packages":{"node_modules/@corp/x":{"version":"1.0.0","resolved":"https://npm.corp.example/@corp/x.tgz","integrity":"` + integrity + `"}}}`
	}
	p := newProject(t, map[string]string{ci: "jobs: {a: {steps: [{uses: actions/checkout@v4}]}}"})
	p.private = "corp"
	p.write(t, "package-lock.json", private("sha512-one"))
	if err := doInit(t.Context(), slog.New(slog.DiscardHandler), p.root, p.workflows, p.lock, buildResolvers(), testutil.Signer(t)); err != nil {
		t.Fatal(err)
	}
	if out, code := p.check(t); code != ExitClean || len(out.NotCovered) != 1 {
		t.Errorf("unchanged: exit %d, %+v, not covered %+v", code, out.Selection, out.NotCovered)
	}
	p.write(t, "package-lock.json", private("sha512-two"))
	if _, code := p.check(t); code != ExitFinding {
		t.Errorf("another file: exit %d", code)
	}
	p.write(t, "package-lock.json", `{"packages":{"node_modules/corp":{"version":"1.0.0","integrity":"sha512-one"}}}`)
	if err := doInit(t.Context(), slog.New(slog.DiscardHandler), p.root, p.workflows, p.lock, buildResolvers(), testutil.Signer(t)); err == nil {
		t.Error("a package npm should have but has not was recorded")
	}
}
