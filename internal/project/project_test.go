package project

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/testutil"
)

func TestDiscoverWorkflows(t *testing.T) {
	paths, err := discoverWorkflows(testutil.TestdataDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("expected at least one workflow file")
	}
	for _, p := range paths {
		// A discovered path must actually resolve to a readable file — that is
		// the property callers depend on, and it holds whether the scan root
		// was given as an absolute or a relative path.
		if _, err := os.Stat(p); err != nil {
			t.Errorf("discovered path %q is not readable: %v", p, err)
		}
		ext := filepath.Ext(p)
		if ext != ".yml" && ext != ".yaml" {
			t.Errorf("unexpected extension: %s", p)
		}
	}
}

// A project without CI configuration has no workflow directory. That is
// "no workflows", not a failure: the local npm, Python or container project
// is exactly the case SCG has to serve first.
func TestDiscoverWorkflows_MissingDirIsNoWorkflows(t *testing.T) {
	paths, err := discoverWorkflows(filepath.Join(t.TempDir(), "nowhere"))
	if err != nil || len(paths) != 0 {
		t.Fatalf("missing directory = %v, %v; want no workflows and no error", paths, err)
	}

	empty := t.TempDir()
	paths, err = discoverWorkflows(empty)
	if err != nil || len(paths) != 0 {
		t.Fatalf("empty directory = %v, %v; want no workflows and no error", paths, err)
	}

	// A path that exists but is not a directory is still a misconfiguration.
	file := filepath.Join(t.TempDir(), "workflows")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverWorkflows(file); err == nil {
		t.Fatal("a file named as the workflow directory should be reported")
	}
}

func TestDiscoverProjectFiles(t *testing.T) {
	dir := t.TempDir()
	// Create lockfiles.
	for _, name := range []string{"package-lock.json", "requirements.txt", "Dockerfile"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// Create a non-lockfile that should be ignored.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}

	paths, _, err := discoverProjectFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 3 {
		t.Fatalf("expected 3 lockfiles, got %d: %v", len(paths), paths)
	}
}

func TestDiscoverProjectFiles_Empty(t *testing.T) {
	dir := t.TempDir()
	paths, _, err := discoverProjectFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Errorf("expected 0 lockfiles, got %d", len(paths))
	}
}

func TestDiscoverProjectFiles_NonexistentDir(t *testing.T) {
	paths, _, err := discoverProjectFiles("/nonexistent/path")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Errorf("expected 0 lockfiles for missing dir, got %d", len(paths))
	}
}

func TestParseProjectFiles(t *testing.T) {
	dir := t.TempDir()

	// Create a package-lock.json.
	npmContent := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/express":{"version":"4.21.0"}}}`)
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), npmContent, 0644); err != nil {
		t.Fatal(err)
	}

	// Create a requirements.txt.
	pypiContent := []byte("requests==2.31.0\n")
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), pypiContent, 0644); err != nil {
		t.Fatal(err)
	}

	paths := []string{
		filepath.Join(dir, "package-lock.json"),
		filepath.Join(dir, "requirements.txt"),
	}

	results, err := parseProjectFiles(paths)
	if err != nil {
		t.Fatal(err)
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	types := make(map[string]bool)
	for _, r := range results {
		types[r.Type] = true
	}
	if !types["npm"] {
		t.Error("expected npm parse result")
	}
	if !types["pypi"] {
		t.Error("expected pypi parse result")
	}
}

// The project root is the working directory unless the conventional
// .github/workflows layout names a repository root, or -root says otherwise.
func TestResolveProjectRoot(t *testing.T) {
	cases := []struct{ root, workflows, want string }{
		{"", ".github/workflows", "."},
		{"", "/srv/app/.github/workflows", "/srv/app"},
		{"", "ci/pipelines", "."},
		{"/explicit", "/srv/app/.github/workflows", "/explicit"},
	}
	for _, c := range cases {
		if got := filepath.ToSlash(Root(c.root, c.workflows)); got != c.want {
			t.Errorf("resolveProjectRoot(%q, %q) = %q, want %q", c.root, c.workflows, got, c.want)
		}
	}
}

// declaredDependencies reads the same inputs scg init records, so the two
// sets are comparable. A project that cannot be read from here yields
// nothing, which the caller reports as unchecked rather than as removals.
func TestDeclaredDependencies(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("httpx==0.28.1\nboto3>=1.34.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	declared, err := Read(root, filepath.Join(root, ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, wf := range declared {
		for _, tool := range wf.Tools {
			refs = append(refs, tool.Reference)
		}
	}
	if len(refs) != 1 || refs[0] != "httpx@0.28.1" {
		t.Fatalf("refs = %v, want only the pinned requirement", refs)
	}

	empty, err := Read(t.TempDir(), filepath.Join(t.TempDir(), ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("an empty project declared %d files", len(empty))
	}
}

func TestRead_CoversWhatGitHubLocks(t *testing.T) {
	root := t.TempDir()
	workflows := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(workflows, 0o750); err != nil {
		t.Fatal(err)
	}
	lock := "version: v0.0.3\ndependencies:\n  'acme/nested@v1':\n    ref: v1\n    commit: sha1-" + strings.Repeat("b", 40) + "\n"
	if err := os.WriteFile(filepath.Join(workflows, "actions.lock"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := Read(root, workflows)
	if err != nil || len(files) != 1 || len(files[0].Tools) != 1 || files[0].Tools[0].Reference != "acme/nested@v1" {
		t.Fatalf("%+v, %v", files, err)
	}
}

// Cargo.lock does not say where a crate without a source lies, and Cargo's own
// configuration can take crates from elsewhere.
func TestRead_Crates(t *testing.T) {
	root := t.TempDir()
	for file, content := range map[string]string{
		"Cargo.lock":             "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n[[package]]\nname = \"gone\"\nversion = \"1.0.0\"\n",
		"Cargo.toml":             "[package]\nname = \"app\"\n",
		"crates/a/Cargo.toml":    "[package]\nname = \"core\"\nversion.workspace = true\n",
		"vendor/gone/Cargo.toml": "[package]\nname = \"gone\"\n",
		".cargo/config.toml":     "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := Read(root, filepath.Join(root, ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, wf := range files {
		for _, u := range wf.Unsupported {
			got = append(got, u.Raw)
		}
	}
	if len(got) != 2 || got[0] != "gone without a source" || !strings.HasPrefix(got[1], ".cargo/config.toml source") {
		t.Errorf("%q", got)
	}
}

// Go builds what lies in vendor and compares it with nothing, so go.sum does not
// speak for it.
func TestDiscoverProjectFiles_GoVendor(t *testing.T) {
	root := t.TempDir()
	for _, file := range []string{"go.sum", "vendor/modules.txt", "vendor/a.example/b/vendor/modules.txt", "sub/copies/modules.txt", "node_modules/x/vendor/modules.txt"} {
		path := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"vendor/modules.txt"}
	if err := os.Symlink("copies", filepath.Join(root, "sub", "vendor")); err == nil {
		want = []string{"sub/vendor/modules.txt", "vendor/modules.txt"}
	}
	paths, notRead, err := discoverProjectFiles(root)
	if err != nil || len(paths) != 1 {
		t.Fatalf("%v, %v", paths, err)
	}
	var got []string
	for _, wf := range notRead {
		got = append(got, wf.Unsupported[0].Raw)
	}
	if !slices.Equal(got, want) {
		t.Errorf("not covered: %q, want %q", got, want)
	}
}

// Cargo reads its configuration in every directory up from the project, and in the files
// that one includes.
func TestRead_CargoConfigurationElsewhere(t *testing.T) {
	top := t.TempDir()
	write := func(file, content string) {
		t.Helper()
		path := filepath.Join(top, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".git/HEAD", "ref: refs/heads/main\n")
	write("sub/Cargo.lock", "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n")
	write("sub/Cargo.toml", "[package]\nname = \"app\"\n")
	write("sub/template/.cargo/config.toml", "target = {{ target }}\n")
	write(".cargo/config.toml", "include = \"more.toml\"\n")
	read := func(root string) []string {
		t.Helper()
		files, err := Read(root, filepath.Join(root, ".github", "workflows"))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, wf := range files {
			for _, u := range wf.Unsupported {
				got = append(got, u.Raw)
			}
		}
		return got
	}
	sub := filepath.Join(top, "sub")
	write(".cargo/more.toml", "[build]\njobs = 2\n")
	if got := read(sub); len(got) != 1 || !strings.HasPrefix(got[0], "template/.cargo/config.toml unreadable") {
		t.Errorf("harmless above: %q", got)
	}
	write(".cargo/more.toml", "[source.crates-io]\nreplace-with = \"v\"\n")
	first := read(sub)
	if len(first) != 2 || !strings.HasPrefix(first[0], "../.cargo/config.toml source") {
		t.Fatalf("above: %q", first)
	}
	write(".cargo/more.toml", "[source.crates-io]\nreplace-with = \"w\"\n")
	if second := read(sub); len(second) != 2 || second[0] == first[0] {
		t.Errorf("a changed include looks the same: %q", second)
	}
	// A file that is not there hides none after it, and an optional one is nothing to tell.
	write(".cargo/config.toml", "include = [{path = \"none.toml\", optional = true}]\n")
	if got := read(sub); len(got) != 1 {
		t.Errorf("an optional file that is not there: %q", got)
	}
	write(".cargo/config.toml", "include = [{path = \"none.toml\", optional = true}, \"gone.toml\", \"config.toml\", \"more.toml\"]\n")
	if got := read(sub); len(got) != 2 || !strings.Contains(got[0], "gone.toml") || !strings.Contains(got[0], "source") {
		t.Errorf("after a missing file: %q", got)
	}
	var many strings.Builder
	for i := range maxIncludes {
		name := fmt.Sprintf("m%d.toml", i)
		write(".cargo/"+name, "")
		fmt.Fprintf(&many, "%q,", name)
	}
	write(".cargo/config.toml", "include = ["+many.String()+"]\n")
	if _, err := Read(sub, filepath.Join(sub, "none")); err == nil {
		t.Error("files beyond the limit were passed over")
	}

	write("other/deep/x", "")
	write("other/x.toml", "paths = [\"y\"]\n")
	write(".cargo/config.toml", "include = \"../l/../x.toml\"\n")
	write("other/.cargo/config.toml", "paths = [\"z\"]\n")
	write("other/app/Cargo.toml", "[package]\nname = \"app\"\n")
	if os.Symlink(filepath.Join("other", "deep"), filepath.Join(top, "l")) != nil || os.Symlink(filepath.Join("other", "app"), filepath.Join(top, "link")) != nil {
		t.Skip("no symbolic links here")
	}
	if got := read(sub); len(got) != 2 || !strings.Contains(got[0], "paths") {
		t.Errorf("a file behind a link: %q", got)
	}
	write("other/x.toml", "include = \"y.toml\"\n")
	write("other/y.toml", "paths = [\"y\"]\n")
	write("y.toml", "")
	if got := read(sub); len(got) != 2 || !strings.Contains(got[0], "paths") {
		t.Errorf("a file beside one behind a link: %q", got)
	}
	write(".cargo/config.toml", "include = [\"a.toml\", \"../k/b.toml\"]\n")
	write(".cargo/a.toml", "include = [{path = \"s.toml\", optional = true}]\n")
	write("k/s.toml", "paths = [\"s\"]\n")
	if err := os.Symlink(filepath.Join("..", ".cargo", "a.toml"), filepath.Join(top, "k", "b.toml")); err != nil {
		t.Fatal(err)
	}
	if got := read(sub); len(got) != 2 || !strings.Contains(got[0], "paths") {
		t.Errorf("one file by two paths: %q", got)
	}
	if got := read(filepath.Join(top, "link")); len(got) != 2 || !strings.Contains(got[0], "../.cargo/config.toml paths") {
		t.Errorf("above the target of a link: %q", got)
	}
}
