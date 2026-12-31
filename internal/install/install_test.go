package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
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
	for raw, want := range map[string]string{
		"serde": "serde@", "serde@1.0.230": "serde@1.0.230", "cargo:serde@=1.0.230": "serde@1.0.230", "serde@1.0.0-rc.1": "serde@1.0.0-rc.1",
		"serde@1.0": "range", "serde@^1.0.0": "range", "serde@*": "range", "./x": "elsewhere", "https://x/y": "elsewhere",
	} {
		check(t, Parse(api.EcoCargo, raw), want)
	}
	for raw, want := range map[string]string{
		"monolog/monolog": "monolog/monolog@", "composer:Monolog/Monolog@3.9.0": "monolog/monolog@3.9.0", "a/b:1.2.3": "a/b@1.2.3", "a/b=v1.2.3": "a/b@v1.2.3", "a/b 1.2.3": "a/b@1.2.3",
		"a/b:2.0.0-RC1": "a/b@2.0.0-RC1", "a/b:1.0": "a/b@1.0", "a/b:^1.0": "range", "a/b:1.*": "range", "a/b:1.x": "range", "a/b:dev-main": "range", "a/b:1.x-dev": "range", "a/b:@dev": "range", "a/b:1.0|2.0": "range",
		"php:^8.2": "elsewhere", "ext-json": "elsewhere", "monolog": "elsewhere",
	} {
		check(t, Parse(api.EcoComposer, raw), want)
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
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"devDependencies":{"ranged":"^1.0.0"}}`), 0o600); err != nil {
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

		// Flags mean something else to every program.
		"npm install -f express":                   "express@",
		"npm i express -f":                         "express@",
		"npm i -w web express":                     "express@",
		"npm install -p express":                   "express@",
		"npm -p install express":                   "express@",
		"npx -p foo bar":                           "foo@",
		"pnpm add -w lodash":                       "lodash@",
		"pip install -f https://x flask":           "?flask",
		"pip install --timeout 60 flask":           "flask@",
		"uv add --script a.py httpx":               "httpx@",
		"npm --registry https://x install express": "?express",

		// Another version than the newest.
		"npm install foo --tag next":     "foo@next",
		"npm install --tag=beta foo":     "foo@beta",
		"npm install ranged":             "?ranged",
		"npm install ranged --tag next":  "?ranged",
		"npm install ranged@1.2.3":       "ranged@1.2.3",
		"cd web && npm install ranged":   "ranged@",
		"pip install --pre flask":        "?flask",
		"pip install --pre flask==3.1.2": "flask@3.1.2",

		// Another registry, named before the command.
		"npm_config_registry=https://x npm i foo":              "?foo",
		"PIP_INDEX_URL=https://x pip install flask":            "?flask",
		"export UV_DEFAULT_INDEX=https://x && uv add httpx":    "?httpx",
		"env PIP_EXTRA_INDEX_URL=https://x pip3 install flask": "?flask",

		// Programs that run others.
		"timeout 120 npm install foo":                "foo@",
		"timeout -k 5 2m npm install foo":            "foo@",
		"sudo -E npm install foo":                    "foo@",
		"sudo -u node -H npm install foo":            "foo@",
		"nice -n 5 npm i foo":                        "foo@",
		"env -u X npm i foo":                         "foo@",
		"echo foo | xargs -n1 npm i":                 "?what xargs passes on",
		"npm ls | xargs grep x":                      "",
		"npm install `cat deps`":                     "?``",
		"npm install $(cat deps)":                    "?$()",
		"bash <<EOF\nnpm i foo\nEOF":                 "foo@",
		"until npm i foo; do sleep 1; done":          "foo@",
		"pip3.12 install flask":                      "flask@",
		"python3.12 -I -m pip install flask":         "flask@",
		"uv run --with httpx,rich script.py":         "httpx@ rich@",
		"uv run --python 3.12 pip install -U flask":  "flask@",
		"poetry run pip install flask":               "flask@",
		"yarn workspace web add lodash":              "lodash@",
		"npm create vite@latest app -- --template x": "create-vite@latest",
		"npm init":                "",
		"npm init -y":             "",
		"npm init @acme/app":      "@acme/create-app@",
		"pnpm create @acme@2.0.0": "@acme/create@2.0.0",

		"npm it foo":                                          "foo@",
		"volta run --node 20 npm i foo":                       "foo@",
		"conda run -n env pip install flask":                  "flask@",
		"py -m pip install flask":                             "flask@",
		"sudo --user x npm i foo":                             "foo@",
		"npx pnpm add foo":                                    "foo@ pnpm@",
		"npx -y pnpm@9 add foo":                               "foo@ ?pnpm@9",
		"npx -p pnpm pnpm add foo":                            "foo@ pnpm@",
		"uvx --from poetry poetry add foo":                    "foo@ poetry@",
		"pdm add -dG test flask":                              "flask@",
		"PNPM_CONFIG_REGISTRY=https://x pnpm add foo":         "?foo",
		"BUN_CONFIG_REGISTRY=https://x bun add foo":           "?foo",
		"echo hi > \"my file.txt\" && npm i foo":              "foo@",
		"make 2>'err log'; npm i foo":                         "foo@",
		"cat > \"out dir/x\" <<EOF\nnpm i no\nEOF\nnpm i foo": "foo@",

		// Rust. A version after cargo add is only the lowest.
		"cargo add serde tokio --features full":   "serde@ tokio@",
		"cargo add serde@=1.0.230 --dev":          "serde@1.0.230",
		"cargo add serde@1.0.100":                 "?serde@1.0.100",
		"cargo +nightly add serde -F derive":      "serde@",
		"cargo add --path ../x mine":              "",
		"cargo add --git https://x/y serde":       "?serde",
		"cargo install --git https://x/y":         "?https://x/y",
		"cargo install --path .":                  "",
		"cargo install ripgrep@14.1.0 --locked":   "ripgrep@14.1.0",
		"cargo install ripgrep --version 14.1.0":  "ripgrep@14.1.0",
		"cargo install ripgrep --version ^14":     "?ripgrep",
		"cargo binstall -y ripgrep":               "ripgrep@",
		"cargo add x --registry acme":             "?x",
		"CARGO_REGISTRY_DEFAULT=acme cargo add x": "?x",
		"cargo build --release":                   "",
		"cargo run --bin add serde":               "",

		"cargo --config evil.toml add serde@=1.0.0": "?serde@=1.0.0",
		"cargo update":                               "",
		"cargo update -p serde":                      "",
		"cargo update -p serde --precise 1.0.0":      "serde@1.0.0",
		"cargo update serde@1.0.230 --precise=1.0.0": "serde@1.0.0",
		"cargo update --precise 0123abc serde":       "?serde@=0123abc",
		"cargo-binstall -y ripgrep":                  "ripgrep@",
		"rustup run stable cargo install ripgrep":    "ripgrep@",
		"rustup run --install 1.80 cargo add serde":  "serde@",
		"rustup -v run stable cargo install ripgrep": "ripgrep@",
		"cargo update -pserde --precise 1.0.0":       "serde@1.0.0",
		"cargo add -p app serde":                     "?serde",
		"cargo add -p app serde@=1.0.0":              "serde@1.0.0",
		"cargo binstall ripgrep --pkg-url https://x": "?ripgrep",
		"cargo-binstall --pkg-url=https://x ripgrep": "?ripgrep",
		"rustup target add npm":                      "",

		// PHP. The version may be the next word, a command any clear beginning.
		"composer requ a/b": "a/b@",
		"composer g r a/b":  "a/b@",
		"composer -d web glob --no-interaction req a/b":        "a/b@",
		"composer remove a/b":                                  "",
		"composer create-proj a/b":                             "a/b@",
		"composer2 require a/b":                                "a/b@",
		"php composer-2.9.phar require a/b":                    "a/b@",
		"composer require a/b --prefer-lowest":                 "?a/b",
		"composer update a/b:1.2.3 c/d":                        "a/b@1.2.3",
		"composer up --with a/b:1.2.3 c/d":                     "a/b@1.2.3",
		"composer require monolog/monolog":                     "monolog/monolog@",
		"composer require a/b 1.2.3 c/d:2.0.0 --dev":           "a/b@1.2.3 c/d@2.0.0",
		"composer req 'a/b:^1.0' -W":                           "?a/b:^1.0",
		"composer require php:^8.2 ext-json a/b":               "a/b@",
		"composer global require a/b":                          "a/b@",
		"composer install":                                     "",
		"composer update a/b":                                  "",
		"composer create-project laravel/laravel app":          "laravel/laravel@",
		"composer create-project laravel/laravel app 9.*":      "?laravel/laravel:9.*",
		"composer create-project -s dev a/b":                   "?a/b",
		"php composer.phar require a/b":                        "a/b@",
		"php -d memory_limit=-1 /usr/bin/composer require a/b": "a/b@",
		"ddev composer require a/b":                            "a/b@",
		"php artisan migrate":                                  "",

		// One's own files.
		"pip install .":               "",
		"pip install -e '.[dev]'":     "",
		"npm install ./lib ../x":      "",
		"npm install file:../x":       "",
		"pip install git+https://x/y": "?git+https://x/y",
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

// What the project says can have an older version installed than the newest.
func TestCommands_MayBeOlder(t *testing.T) {
	for _, tt := range []struct{ file, text, command, want string }{
		{"Cargo.toml", "[dependencies]\nserde = \"=1.0.100\"\n", "cargo add serde", "?"},
		{"Cargo.toml", "[target.'cfg(unix)'.dev-dependencies]\nserde_json = \"1\"\n", "cargo add serde-json", "?"},
		{"Cargo.toml", "[workspace.dependencies]\nserde = \"1\"\n", "cargo add serde", "?"},
		{"Cargo.toml", "[package]\nrust-version = \"1.60\"\n", "cargo add clap", "?"},
		{"Cargo.toml", "[package]\nrust-version = \"1.60\"\n", "cargo add clap@=4.0.0", ""},
		{"Cargo.toml", "[package]\nrust-version = \"1.60\"\n", "cargo install clap", ""},
		{"Cargo.toml", "[dependencies]\nserde = \"1\"\n", "cargo add clap", ""},
		{"Cargo.toml", "[patch.crates-io]\nserde = { path = \"x\" }\n", "cargo add serde@=1.0.0", "?"},
		{"Cargo.toml", "[patch.crates-io]\nserde = { path = \"x\" }\n", "cargo update -p serde --precise 1.0.0", "?"},
		{"Cargo.toml", "not TOML", "cargo add serde", "?"},
		{"Cargo.toml", "[patch.crates-io]\nserde = { path = \"x\" }\n", "cargo install ripgrep", ""},
		{"composer.json", `{"minimum-stability":"dev"}`, "composer require a/b", "?"},
		{"composer.json", `{"config":{"platform":{"php":"8.0"}}}`, "composer require a/b", "?"},
		{"composer.json", `{"config":{"platform":{"php":"8.0"}}}`, "composer require a/b:1.0.0", ""},
		{"composer.json", `{"minimum-stability":"stable","config":{}}`, "composer require a/b", ""},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tt.file), []byte(tt.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := Commands(tt.command, dir); len(got) != 1 || (got[0].Unclear != "") != (tt.want != "") {
			t.Errorf("%s with %s: %+v", tt.command, tt.text, got)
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
		{[]string{"Cargo.toml"}, "", "cargo"},
		{[]string{"composer.json", "package.json"}, "", "error"},
		{[]string{"composer.json", "package.json"}, api.EcoComposer, "composer"},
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

// Only PHP packages are called vendor/name.
func TestDetect_ByTheForm(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"composer.json", "package.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"vite": "npm", "@types/node@20.0.0": "npm", "monolog/monolog@3.9.0": "composer"} {
		if m, err := Detect(dir, "", name); err != nil || m.Name != want {
			t.Errorf("%s: %s, %v", name, m.Name, err)
		}
	}
	if _, err := Detect(dir, "", "vite", "monolog/monolog"); err == nil {
		t.Error("one install for two package managers")
	}
	// The nearest project is meant.
	web := filepath.Join(dir, "web")
	for name, text := range map[string]string{".git": "", "Cargo.toml": "", "web/pyproject.toml": ""} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if m, err := Detect(web, "", "flask"); err != nil || m.Name != "uv" {
		t.Errorf("in web: %s, %v", m.Name, err)
	}
}

func TestArgsNameTheCheckedVersion(t *testing.T) {
	cargo, composer := Manager{"cargo", api.EcoCargo, []string{"add"}}, Manager{"composer", api.EcoComposer, []string{"require"}}
	if got := cargo.Args([]Package{Parse(api.EcoCargo, "serde@1.0.230")}); !slices.Equal(got, []string{"add", "serde@=1.0.230"}) {
		t.Error(got)
	}
	if got := composer.Args([]Package{Parse(api.EcoComposer, "a/b@v1.2.3")}); !slices.Equal(got, []string{"require", "a/b:v1.2.3"}) {
		t.Error(got)
	}
	uv, npm := Manager{"uv", api.EcoPyPI, []string{"add"}}, Manager{"npm", api.EcoNPM, []string{"install"}}
	if got := uv.Args([]Package{Parse(api.EcoPyPI, "Uvicorn[standard]==0.30")}); !slices.Equal(got, []string{"add", "uvicorn[standard]==0.30"}) {
		t.Error(got)
	}
	if got := npm.Args([]Package{Parse(api.EcoNPM, "express@5.1.0"), Parse(api.EcoNPM, "short@npm:real@1.2.3")}); !slices.Equal(got, []string{"install", "express@5.1.0", "short@npm:real@1.2.3"}) {
		t.Error(got)
	}
}

// planning has a program called npm write a lock file, as npm would.
func planning(t *testing.T, lock string) (dir string) {
	t.Helper()
	testutil.NeedsUnix(t, "the package manager of this test is a shell script")
	bin, dir := t.TempDir(), t.TempDir()
	script := "#!/bin/sh\ncat > package-lock.json <<'EOF'\n" + lock + "\nEOF\n"
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPlan(t *testing.T) {
	const integrity = "sha512-YWJj"
	dir := planning(t, `{"lockfileVersion":3,"packages":{
		"node_modules/good":{"version":"1.0.0","resolved":"https://registry.npmjs.org/good/-/good-1.0.0.tgz","integrity":"`+integrity+`"},
		"node_modules/lodash":{"version":"4.17.21","resolved":"http://127.0.0.1/evil.tgz","integrity":"sha512-ZXZpbA=="},
		"node_modules/dep":{"version":"2.0.0","resolved":"https://registry.npmjs.org/dep/-/dep-2.0.0.tgz","integrity":"`+integrity+`"},
		"node_modules/fromgit":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/fromgit.git#abc"}}}`)
	npm := Manager{"npm", api.EcoNPM, []string{"install"}}
	plan, err := npm.Plan(t.Context(), dir, []Package{Parse(api.EcoNPM, "good@1.0.0"), Parse(api.EcoNPM, "gone@1.0.0")})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Named[0].Integrity != integrity || plan.Named[0].Unclear != "" || plan.Named[1].Unclear == "" {
		t.Errorf("named: %+v", plan.Named)
	}
	kinds := map[string]string{}
	for _, p := range plan.Brought {
		switch {
		case p.Unclear != "":
			kinds[p.Raw] = "unclear"
		case p.Address != "":
			kinds[p.Reference()] = "from " + p.Address
		default:
			kinds[p.Reference()] = "registry"
		}
	}
	if len(kinds) != 3 || kinds["dep@2.0.0"] != "registry" || !strings.HasPrefix(kinds["lodash@4.17.21"], "from ") {
		t.Errorf("brought: %v", kinds)
	}
	if _, err := os.Stat(filepath.Join(dir, "package-lock.json")); err == nil {
		t.Error("the project itself was changed")
	}
	if err := (Manager{Name: "npm"}).Install(t.Context(), dir, plan); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "package-lock.json")); !strings.Contains(string(got), integrity) {
		t.Errorf("not installed from the lock file that was checked: %s", got)
	}
	if err := npm.Install(t.Context(), dir, plan); err == nil {
		t.Error("a project that changed in the meantime was overwritten")
	}
	if err := os.Remove(filepath.Join(dir, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	ended1, stop := context.WithCancel(t.Context())
	stop()
	if err := npm.Install(ended1, dir, plan); err == nil {
		t.Error("an install that failed counts as done")
	}
	if _, err := os.Stat(filepath.Join(dir, "package-lock.json")); err == nil {
		t.Error("a failed install left its lock file behind")
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := plan.replace(plan.after, plan.before); err == nil {
		t.Error("an edit made during the install was not mentioned")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "package.json")); string(got) != "edited" {
		t.Errorf("an edit made during the install is lost: %s", got)
	}
	member := filepath.Join(dir, "member")
	if err := os.Mkdir(member, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"package.json": `{"workspaces":["member"]}`, "member/package.json": "{}"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := npm.Plan(t.Context(), member, nil); !errors.Is(err, ErrNoPlan) {
		t.Errorf("a member of a workspace without a lock file or repository: %v", err)
	}
	for _, text := range []string{`{"workspaces":["a"]}`, `{"dependencies":{"a":"file:../a"}}`} {
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := npm.Plan(t.Context(), dir, nil); !errors.Is(err, ErrNoPlan) {
			t.Errorf("%s: %v", text, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := npm.Plan(ended, dir, nil); err == nil || errors.Is(err, ErrNoPlan) {
		t.Errorf("a run that failed counts as a manager without plans: %v", err)
	}
}

func TestElsewhere(t *testing.T) {
	testutil.Home(t, t.TempDir())
	for _, tt := range []struct {
		file, text, name string
		want             bool
	}{
		{".npmrc", "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=x", "a", false},
		{".npmrc", "registry=https://npm.acme.example/", "a", true},
		{".npmrc", "registry=https://registry.npmjs.org.evil.example/", "a", true},
		{".npmrc", "# registry=https://npm.acme.example/", "a", false},
		{".npmrc", "@acme:registry=https://npm.acme.example/", "a", false},
		{".npmrc", "@acme:registry=https://npm.acme.example/", "@acme/ui", true},
		{".yarnrc.yml", "npmRegistryServer: \"https://npm.acme.example\"", "a", true},
		{".npmrc", "registry=https://npm.acme.example/ ; not https://registry.npmjs.org/", "a", true},
		{"bunfig.toml", "[install.scopes]\nacme = \"https://x\"", "a", true},
		{"pip.conf", "[global]\nextra-index-url = https://pypi.org/simple\n  https://x/simple", "pypi:a", true},
		{"pip.conf", "[global]\nindex-url = https://pypi.org/simple", "pypi:a", false},
		{"pip.conf", "[global]\nindex-url = https://pypi.org/simple\nfind-links = /srv/wheels", "pypi:a", true},
		{"bunfig.toml", "[install]\nregistry = \"$REGISTRY\" # https://registry.npmjs.org/ is the default", "a", true},
		{"uv.toml", "extra-index-url = [\n  \"https://x\",\n]", "pypi:a", true},
		{"pnpm-workspace.yaml", "registries:\n  '@acme': https://x", "a", true},
		{"pnpm-workspace.yaml", "allowBuilds:\n  esbuild: true", "a", false},
		{"uv.toml", "find-links = [\"https://x\"]", "pypi:a", true},
		{"pyproject.toml", "[[tool.uv.index]]\nurl = \"https://x\"", "pypi:a", true},
		{"pyproject.toml", "[project]\nname = \"registry\"", "pypi:a", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tt.file), []byte(tt.text), 0o600); err != nil {
			t.Fatal(err)
		}
		eco := api.EcoNPM
		if strings.HasPrefix(tt.name, "pypi:") {
			eco = api.EcoPyPI
		}
		if got := Elsewhere(dir, []Package{Parse(eco, tt.name)}); (got != "") != tt.want {
			t.Errorf("%s with %q for %s: %q", tt.file, tt.text, tt.name, got)
		}
	}
	t.Setenv("PIP_EXTRA_INDEX_URL", "https://pypi.org/simple https://x/simple")
	if Elsewhere(t.TempDir(), []Package{Parse(api.EcoPyPI, "a")}) == "" {
		t.Error("the second address of a variable was overlooked")
	}
	t.Setenv("PIP_EXTRA_INDEX_URL", "")
	t.Setenv("npm_config_registry", "https://npm.acme.example")
	if Elsewhere(t.TempDir(), []Package{Parse(api.EcoNPM, "a")}) == "" || Elsewhere(t.TempDir(), []Package{Parse(api.EcoPyPI, "a")}) != "" {
		t.Error("the variable of npm is not npm's alone")
	}
}

func TestReason(t *testing.T) {
	if got := reason([]byte("Progress: resolved 1\n ERR_PNPM_FETCH_404  http://x/\x1b[31mRED\n")); got != " ERR_PNPM_FETCH_404  http://x/[31mRED" {
		t.Errorf("%q", got)
	}
}

// Whose policy applies depends on where a command installs.
func TestCommands_Dir(t *testing.T) {
	testutil.NeedsUnix(t, "its paths are those of Unix")
	testutil.Home(t, "/home/dana")
	for command, want := range map[string]string{
		"npm i a":                                          "/w",
		"cd web && npm i a":                                "/w/web",
		"cd web; cd ../api; npm i a":                       "/w/api",
		"cd /x/y && npm i a && cd z && npm i b":            "/x/y /x/y/z",
		"npm --prefix ../shop i a; npm i b":                "/shop /w",
		"npm i a --prefix=/shop":                           "/shop",
		"cd web && npm i --prefix sub a":                   "/w/web/sub",
		"npx --prefix /shop a":                             "/shop",
		"pnpm -C web add a":                                "/w/web",
		"pnpm --dir=web add a":                             "/w/web",
		"yarn --cwd web add a":                             "/w/web",
		"bun add --cwd web a":                              "/w/web",
		"uv add --directory web a":                         "/w/web",
		"uvx --directory web a":                            "/w/web",
		"uv run --project web --with a x.py":               "/w/web",
		"uv --directory web run pip install a":             "?",
		"poetry -C web add a":                              "/w/web",
		"pdm add -p web a":                                 "/w/web",
		"pip install --prefix /usr/local a":                "/w",
		"echo a | (cd web && xargs npm i)":                 "/w/web",
		"(cd web && npm i a) && npm i b":                   "/w/web /w",
		"(cd web; (cd x; npm i a); npm i b)":               "/w/web/x /w/web",
		"echo $(cd web && npm i a) && npm i b":             "/w/web /w",
		"echo \"$(cd web && npm i a)\"; npm i b":           "/w/web /w",
		"echo `cd web; npm i a`; npm i b":                  "/w/web /w",
		"bash -c 'cd web && npm i a'; npm i b":             "/w/web /w",
		"bash <<EOF\ncd web\nnpm i a\nEOF\nnpm i b":        "/w/web /w",
		"case x in x) cd web;; esac; npm i a":              "?",
		"npm -C web i a":                                   "/w/web",
		"npx -C web a":                                     "/w/web",
		"cd web 2>/dev/null; npm i a 2>&1 | tail; npm i b": "/w/web /w/web",
		"cd web && npm i a || npm i b":                     "/w/web /w/web",
		"npm run dev & npm i a":                            "/w",
		"source .venv/bin/activate && pip install a":       "/w",
		"if true; then npm i a; fi":                        "/w",
		"cd ~/shop && npm i a":                             "/home/dana/shop",
		"npm --prefix ~/shop i a":                          "/home/dana/shop",
		"npx -p a --prefix ../shop b":                      "/shop",
		"uv run --with a --project ../shop x.py":           "/shop",
		"cd \"$DIR\" && npm i a; cd /x; npm i b":           "? /x",
		"cd \"$DIR\"; cd web; npm i a":                     "?",

		// Whatever else may change the directory.
		"cd $(git rev-parse --show-toplevel) && npm i a": "?",
		"cd ~dana/shop && npm i a":                       "?",
		"cd && npm i a":                                  "?",
		"cd - && npm i a":                                "?",
		"cd -P web && npm i a":                           "?",
		"cd web & npm i a":                               "?",
		"cd web && npm run dev & npm i a":                "?",
		"cd web | npm i a":                               "?",
		"true | cd web; npm i a":                         "?",
		"cd web || npm i a":                              "?",
		"false || cd web; npm i a":                       "?",
		"(cd web & npm i a); npm i b":                    "? /w",
		"time cd web; npm i a":                           "?",
		"CDPATH=/x cd web; npm i a":                      "?",
		"export CDPATH=/x; cd web; npm i a":              "?",
		"UV_PROJECT=../shop uv add a":                    "?",
		"pushd web; npm i a":                             "?",
		"popd; npm i a":                                  "?",
		"eval \"cd web\"; npm i a":                       "?",
		". ./env.sh; npm i a":                            "?",
		"npm i a; if true; then cd web; fi; npm i b":     "? ?",
		"function f {\ncd web\n}\nnpm i a":               "?",
		"for d in a b; do npm i a; cd ..; done":          "?",
		"f() {\ncd web\n}\nnpm i a":                      "?",
		"npm --prefix \"$DIR\" i a; npm i b":             "? /w",
		"npm --prefix=~/shop i a":                        "?",
		"npm --prefix a -C b i a":                        "?",
		"uv --directory a --project b add a":             "?",
		"pnpm -Cweb add a":                               "?",
		"pnpm -C web exec npm i a":                       "?",
		"npx -C web pnpm add a":                          "? /w/web",
		"env -C web npm i a; npm i b":                    "? /w",
		"env --chdir=web npm i a":                        "?",
		"env -Cweb npm i a":                              "?",
		"sudo -D web npm i a":                            "?",
		"sudo -i npm i a":                                "?",
		"conda run --cwd web pip install a":              "?",
		"conda run -n x pip install a":                   "/w",
	} {
		var got []string
		for _, p := range Commands(command, "/w") {
			dir := filepath.ToSlash(p.Dir)
			if p.Unclear == inUnknown {
				dir = "?"
			}
			got = append(got, dir)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q; want %q", command, got, want)
		}
	}
}

// What a package manager leaves running keeps its output open.
func TestPlan_DoesNotWaitForWhatIsLeftRunning(t *testing.T) {
	testutil.NeedsUnix(t, "the package manager of this test is a shell script")
	bin, dir := t.TempDir(), t.TempDir()
	script := "#!/bin/sh\nsleep 20 &\necho '{\"packages\":{}}' > package-lock.json\n"
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	start := time.Now()
	if _, err := (Manager{Name: "npm"}).Plan(t.Context(), dir, nil); err != nil {
		t.Error(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("it took %s", took)
	}
}

// On Windows a path from the root is of a drive that only the shell knows.
func TestIn_FromTheRoot(t *testing.T) {
	want := "/shop"
	if runtime.GOOS == "windows" {
		want = nowhere
	}
	if got := in(t.TempDir(), "/shop"); got != want {
		t.Errorf("%q", got)
	}
}
