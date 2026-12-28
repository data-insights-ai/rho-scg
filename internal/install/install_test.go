package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
)

func TestParse(t *testing.T) {
	for raw, want := range map[string]string{
		"express": "express@", "express@5.1.0": "express@5.1.0", "@types/node@20.0.0": "@types/node@20.0.0", "@types/node": "@types/node@",
		"react@next": "react@next", "x@1.0.0-beta.1": "x@1.0.0-beta.1", "npm:express@5.1.0": "express@5.1.0", "short@npm:real@1.2.3": "real@1.2.3",
		"express@^5": "range", "express@5": "range", "express@5.x": "range", "express@>=1 <2": "range", "express@*": "range",
		"./local": "elsewhere", "../up": "elsewhere", "user/repo": "elsewhere", "git+https://x/y.git": "elsewhere", "x@file:../y": "elsewhere", "https://x/y.tgz": "elsewhere", "x@https://y/z.tgz": "elsewhere",
	} {
		check(t, Parse(api.EcoNPM, raw), want)
	}
	for raw, want := range map[string]string{
		"flask": "flask@", "Flask==3.1.2": "flask@3.1.2", "Zope.Interface": "zope-interface@", "flask@3.1.2": "flask@3.1.2", "ruff@latest": "ruff@",
		"uvicorn[standard]==0.30": "uvicorn@0.30", "uvicorn[standard]": "uvicorn@", "x == 1.0": "x@1.0", "x==1!2.0+local": "x@1!2.0+local", `x==1.0; python_version<"3.9"`: "x@1.0",
		"flask>=2": "range", "flask==3.*": "range", "flask~=3.0": "range", "flask<4": "range",
		".": "elsewhere", "./x": "elsewhere", "git+https://x/y": "elsewhere", "x @ https://y/z.whl": "elsewhere", "dist/x.whl": "elsewhere",
	} {
		check(t, Parse(api.EcoPyPI, raw), want)
	}
}

func check(t *testing.T, p Package, want string) {
	t.Helper()
	got := p.Reference()
	switch p.Unclear {
	case notRegistry:
		got = "elsewhere"
	case aRange:
		got = "range"
	}
	if got != want {
		t.Errorf("%s %s: %s; want %s", p.Ecosystem, p.Raw, got, want)
	}
}

func TestCommands(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", ".bin", "vitest"), 0o755); err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string]string{
		"npm install express":                            "express@",
		"npm i -D express@5.1.0 @types/node":             "express@5.1.0 @types/node@",
		"npm --prefix web install --save-exact left-pad": "left-pad@",
		"cd web && npm install a; pnpm add b | tee log":  "a@ b@",
		"npm install":                                            "",
		"npm ci":                                                 "",
		"npm run install express":                                "",
		"npm test -- install express":                            "",
		"echo npm install express":                               "",
		"echo 'x && npm install express'":                        "",
		"git commit -m \"npm install express\"":                  "",
		"# npm install express":                                  "",
		"cat > a.sh <<'EOF'\nnpm install bad\nEOF\nnpm i good":   "good@",
		"grep x <<< y && npm i good":                             "good@",
		"NODE_ENV=production sudo npm i express 2>&1 >/dev/null": "express@",
		"/usr/local/bin/npm i express":                           "express@",
		"bash -lc 'npm i express && pip install flask'":          "express@ flask@",
		"x=$(npm i express)":                                     "express@",
		"echo \"$(npm i express)\"":                              "express@",
		"npm i $PKG":                                             "?$PKG",
		"npm i express --registry https://npm.example":           "?express",
		"npm i \\\n  express":                                    "express@",
		"pnpm -C web add --filter api zod":                       "zod@",
		"yarn add react@next":                                    "react@next",
		"npx cowsay hello":                                       "cowsay@",
		"npx --yes cowsay@1.6.0 npm install x":                   "cowsay@1.6.0",
		"npx -p typescript tsc --init":                           "typescript@",
		"npx vitest run":                                         "",
		"pnpm dlx create-vite app":                               "create-vite@",
		"pip install flask==3.1.2 -r requirements.txt":           "flask@3.1.2",
		"pip install -r requirements.txt":                        "",
		"pip install -e . requests":                              "requests@",
		"python3 -m pip install 'uvicorn[standard]>=0.3'":        "?uvicorn[standard]>=0.3",
		"python -m venv .venv":                                   "",
		"uv add httpx --group dev":                               "httpx@",
		"uv pip install httpx":                                   "httpx@",
		"uv run pytest":                                          "",
		"uvx ruff@0.14.0 check .":                                "ruff@0.14.0",
		"uvx --from httpie http example.org":                     "httpie@",
		"poetry add -G dev black":                                "black@",
		"pip install --index-url https://x flask":                "?flask",
		"if true; then npm i express; fi":                        "express@",
		"npm i 'unterminated":                                    "unterminated@",
		"":                                                       "",
	} {
		var got []string
		for _, p := range Commands(command, dir) {
			if p.Unclear != "" {
				got = append(got, "?"+p.Raw)
			} else {
				got = append(got, p.Reference())
			}
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q: %q; want %q", command, g, want)
		}
	}
}

func FuzzCommands(f *testing.F) {
	f.Add("npm i \"$(x)\" <<EOF\na\nEOF\n")
	f.Add("a 2>&1 & bash -c 'pip install $'")
	f.Fuzz(func(t *testing.T, command string) { Commands(command, t.TempDir()) })
}

func TestDetect(t *testing.T) {
	for _, tt := range []struct {
		files []string
		eco   api.Ecosystem
		want  string
	}{
		{[]string{"package.json"}, "", "npm"},
		{[]string{"package.json", "pnpm-lock.yaml"}, "", "pnpm"},
		{[]string{"pyproject.toml", "poetry.lock"}, "", "poetry"},
		{[]string{"pyproject.toml", "package.json"}, "", "error"},
		{[]string{"pyproject.toml", "package.json"}, api.EcoPyPI, "uv"},
		{nil, "", "error"},
	} {
		dir := t.TempDir()
		for _, f := range tt.files {
			if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m, err := Detect(dir, tt.eco)
		if err != nil {
			m.Name = "error"
		}
		if m.Name != tt.want {
			t.Errorf("%v: %s, %v; want %s", tt.files, m.Name, err, tt.want)
		}
	}
}

func TestArgsNameTheCheckedVersion(t *testing.T) {
	uv, npm := Manager{"uv", api.EcoPyPI, []string{"add"}}, Manager{"npm", api.EcoNPM, []string{"install"}}
	if got := uv.Args([]Package{Parse(api.EcoPyPI, "Uvicorn[standard]==0.30")}); !slices.Equal(got, []string{"add", "uvicorn[standard]==0.30"}) {
		t.Error(got)
	}
	if got := npm.Args([]Package{Parse(api.EcoNPM, "express@5.1.0"), Parse(api.EcoNPM, "short@npm:real@1.2.3")}); !slices.Equal(got, []string{"install", "express@5.1.0", "short@npm:real@1.2.3"}) {
		t.Error(got)
	}
}

func TestNPMPlan(t *testing.T) {
	got, err := npmPlan([]byte(`{"add":[{"name":"a","version":"1.0.0"},{"name":"a","version":"1.0.0"}],"change":[{"from":{"name":"b","version":"1.0.0"},"to":{"name":"b","version":"2.0.0"}}],"added":2}`))
	if err != nil || len(got) != 2 || got[1].Reference() != "b@2.0.0" {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := npmPlan([]byte(`{"added":3}`)); err == nil {
		t.Error("a plan without names was taken for an empty one")
	}
}
