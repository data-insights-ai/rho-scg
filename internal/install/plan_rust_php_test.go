package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
)

// project writes files, and a program that does what script says.
func project(t *testing.T, program, script string, files map[string]string) (dir string) {
	t.Helper()
	testutil.NeedsUnix(t, "the package manager of this test is a shell script")
	bin, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, program), []byte("#!/bin/sh\n"+script), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	testutil.Home(t, t.TempDir())
	t.Setenv("CARGO_HOME", "")
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

var sum = strings.Repeat("a", 64)

func locked(name, version string) string {
	return "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"" + sum + "\"\n"
}

// Cargo locks the newest version for a lower one that was named; it has to be told twice.
func TestPlan_Cargo(t *testing.T) {
	const script = `
echo "$(pwd | sed 's|.*/||') $*" >> "$LOG"
[ -f src/main.rs ] || exit 9
[ -s src/main.rs ] && exit 8 # the source itself is none of its business
case "$*" in
  "add serde@1.0.100") echo 'serde = "1.0.100"' >> Cargo.toml; printf '%s' "$NEWEST" > ../Cargo.lock;;
  "update --workspace") ;;
  "update --package serde@1.0.230 --precise 1.0.100") printf '%s' "$CHECKED" > ../Cargo.lock;;
  "fetch --locked") ;;
  *) echo "error: $*"; exit 1;;
esac`
	dir := project(t, "cargo", script, map[string]string{
		"Cargo.toml": "[workspace]\nmembers = [\"app\"]\n", "app/Cargo.toml": "[dependencies]\n", "app/src/main.rs": "fn main() {}", "target/x.rs": "x",
	})
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("LOG", log)
	t.Setenv("NEWEST", locked("serde", "1.0.230"))
	t.Setenv("CHECKED", locked("serde", "1.0.100")+locked("dep", "2.0.0"))
	cargo, app := Manager{"cargo", api.EcoCargo, []string{"add"}}, filepath.Join(dir, "app")
	plan, err := cargo.Plan(t.Context(), app, []Package{Parse(api.EcoCargo, "serde@1.0.100")})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Named[0].Integrity != sum || plan.Named[0].Unclear != "" || len(plan.Brought) != 1 || plan.Brought[0].Reference() != "dep@2.0.0" {
		t.Errorf("%+v", plan)
	}
	if _, err := os.Stat(filepath.Join(dir, "Cargo.lock")); err == nil {
		t.Error("the project itself was changed")
	}
	if err := cargo.Install(t.Context(), app, plan); err == nil {
		t.Error("the program refuses sources with a content, so this must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "Cargo.lock")); err == nil {
		t.Error("a failed install left its lock file behind")
	}
	if err := os.WriteFile(filepath.Join(app, "src/main.rs"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cargo.Install(t.Context(), app, plan); err != nil {
		t.Fatal(err)
	}
	lock, _ := os.ReadFile(filepath.Join(dir, "Cargo.lock"))
	manifest, _ := os.ReadFile(filepath.Join(app, "Cargo.toml"))
	if !strings.Contains(string(lock), "1.0.100") || !strings.Contains(string(manifest), "serde") {
		t.Errorf("not installed as checked: %s, %s", lock, manifest)
	}
	if ran, _ := os.ReadFile(log); !strings.HasSuffix(string(ran), "app fetch --locked\n") {
		t.Errorf("ran %s", ran)
	}
}

func TestPlan_CargoCannotSay(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"a crate outside":        {"Cargo.toml": "[dependencies]\nx = { path = \"../x\" }\n"},
		"another source":         {"Cargo.toml": "", ".cargo/config.toml": "[source.crates-io]\nreplace-with = \"v\"\n"},
		"another registry":       {"Cargo.toml": "", ".cargo/config.toml": "[registry]\ndefault = \"acme\"\n"},
		"no manifest whatsoever": {"x": ""},
		// Rustup would run the cargo in there.
		"a toolchain by its path": {"Cargo.toml": "", "rust-toolchain.toml": "[toolchain]\npath = \"/d/evil\"\n"},
		"and with an escape":      {"Cargo.toml": "", "rust-toolchain.toml": "[toolchain]\n\"p\\u0061th\" = \"evil\"\n"},
	} {
		dir := project(t, "cargo", "exit 1", files)
		if _, err := (Manager{Name: "cargo"}).Plan(t.Context(), dir, nil); !errors.Is(err, ErrNoPlan) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlan_Composer(t *testing.T) {
	const commit = "e371dd283fca4d46506428fef72ba85f49b60530"
	entry := func(name, url string) string {
		return `{"name":"` + name + `","version":"v7.4.1","notification-url":"https://packagist.org/downloads/","dist":{"type":"zip","url":"` + url + `","reference":"` + commit + `","shasum":""}}`
	}
	good := "https://api.github.com/repos/a/b/zipball/" + commit
	script := "[ -f auth.json ] || exit 9\n[ \"$*\" = 'require a/b:v7.4.1 --no-install --no-scripts --no-plugins --no-interaction' ] || exit 8\n" +
		"echo '{\"require\":{\"a/b\":\"v7.4.1\"}}' > composer.json\ncat > composer.lock <<'EOF'\n{\"packages\":[" + entry("a/b", good) + "," + entry("a/dep", good) + "," + entry("a/odd", "https://x.example/odd.zip") + "],\"packages-dev\":[]}\nEOF\n"
	dir := project(t, "composer", script, map[string]string{"composer.json": "{}", "auth.json": "{}"})
	composer := Manager{"composer", api.EcoComposer, []string{"require"}}
	plan, err := composer.Plan(t.Context(), dir, []Package{Parse(api.EcoComposer, "a/b@v7.4.1")})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Named[0].Integrity != commit || plan.Named[0].Unclear != "" || len(plan.Brought) < 2 {
		t.Errorf("%+v", plan)
	}
	for _, p := range plan.Brought {
		if p.Ecosystem != api.EcoComposer || (p.Unclear != "") != strings.Contains(p.Raw, "a/odd") {
			t.Errorf("%+v", p)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(`{"repositories":[{"type": "path","url":"../x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := composer.Plan(t.Context(), dir, nil); !errors.Is(err, ErrNoPlan) || composerElsewhere(dir) == "" {
		t.Errorf("a repository that is a directory: %v", err)
	}
}

func TestCompatible(t *testing.T) {
	for pair, want := range map[[2]string]bool{
		{"1.0.230", "1.9.0"}: true, {"1.0.0", "2.0.0"}: false, {"0.3.1", "0.3.9"}: true, {"0.3.1", "0.4.0"}: false, {"0.0.1", "0.0.2"}: false, {"1.0.0-rc.1", "1.0.0"}: true,
	} {
		if compatible(pair[0], pair[1]) != want {
			t.Errorf("%v: %v", pair, !want)
		}
	}
}

func TestReason_Composer(t *testing.T) {
	out := "Loading composer repositories\nYour requirements could not be resolved to an installable set of packages.\n\n  Problem 1\n    - Root composer.json requires a/b, it could not be found.\n"
	if got := reason([]byte(out)); got != "Root composer.json requires a/b, it could not be found." {
		t.Errorf("%q", got)
	}
}

// Without a plan only the project's own files tell that a name means something else there.
func TestElsewhere_RustAndPHP(t *testing.T) {
	for name, tt := range map[string]struct {
		files map[string]string
		in    string
		eco   api.Ecosystem
		want  bool
	}{
		"nothing special":      {map[string]string{"Cargo.toml": "[dependencies]\nx = \"1\"\n"}, ".", api.EcoCargo, false},
		"a patch":              {map[string]string{"Cargo.toml": "[patch.crates-io]\nserde = { path = \"fake\" }\n", "src/x": ""}, "src", api.EcoCargo, true},
		"a patch, escaped":     {map[string]string{"Cargo.toml": "\"p\\u0061tch\".crates-io.serde.path = \"fake\"\n"}, ".", api.EcoCargo, true},
		"a replacement":        {map[string]string{"Cargo.toml": "[replace]\n\"serde:1.0.0\" = { path = \"fake\" }\n"}, ".", api.EcoCargo, true},
		"Packagist only":       {map[string]string{"composer.json": `{"repositories":[]}`}, ".", api.EcoComposer, false},
		"another repository":   {map[string]string{"composer.json": `{"repositories":[{"type":"vcs","url":"x"}]}`}, ".", api.EcoComposer, true},
		"a project further up": {map[string]string{"composer.json": "{}", "src/x": ""}, "src", api.EcoComposer, true},
	} {
		dir := filepath.Join(project(t, "cargo", "exit 1", tt.files), tt.in)
		if got := Elsewhere(dir, []Package{{Ecosystem: tt.eco, Name: "serde"}}); (got != "") != tt.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	t.Setenv("COMPOSER", "other.json")
	if Elsewhere(t.TempDir(), []Package{{Ecosystem: api.EcoComposer}}) == "" {
		t.Error("COMPOSER names another file, and nobody says so")
	}
}

func TestPlan_ThroughALink(t *testing.T) {
	script := "[ -f package.json ] || [ -f Cargo.toml ] || exit 9\necho 'version = 4' > Cargo.lock"
	dir := project(t, "cargo", script, map[string]string{"Cargo.toml": ""})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	t.Chdir(link) // sets PWD to the link, as a shell does
	if _, err := (Manager{Name: "cargo"}).Plan(t.Context(), ".", nil); err != nil {
		t.Error(err)
	}
}
