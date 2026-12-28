package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommit(t *testing.T) {
	id := func(c string) string { return strings.Repeat(c, 40) }
	t.Setenv("GITHUB_SHA", "")
	t.Setenv("CI_COMMIT_SHA", id("e"))
	root := t.TempDir()
	for path, content := range map[string]string{
		"loose/.git/HEAD":                     "ref: refs/heads/feature/x\n",
		"loose/.git/refs/heads/feature/x":     id("a") + "\n",
		"packed/.git/HEAD":                    "ref: refs/heads/main\n",
		"packed/.git/packed-refs":             "# pack-refs with: peeled\n" + id("0") + " refs/heads/main2\n" + id("b") + " refs/heads/main\n",
		"detached/.git/HEAD":                  id("c") + "\n",
		"detached/.git/worktrees/t/HEAD":      "ref: refs/heads/tree\n",
		"detached/.git/worktrees/t/commondir": "../..\n",
		"detached/.git/refs/heads/tree":       id("d") + "\n",
		"tree/.git":                           "gitdir: ../detached/.git/worktrees/t\n",
		"none/file":                           "",
		"escape/.git/HEAD":                    "ref: ../../secret\n",
		"secret":                              "password\n",
	} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for dir, want := range map[string]string{"loose": id("a"), "packed": id("b"), "detached": id("c"), "tree": id("d"), "none": id("e"), "escape": id("e")} {
		if got := Commit(filepath.Join(root, dir)); got != want {
			t.Errorf("%s: %q, want %q", dir, got, want)
		}
	}
	t.Setenv("CI_COMMIT_SHA", "not a commit")
	if got := Commit(filepath.Join(root, "none")); got != "" {
		t.Errorf("sent %q", got)
	}
}
