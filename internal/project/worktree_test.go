package project

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsWorktree(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".git/worktrees/fix/gitdir", filepath.Join(root, "fix", ".git")+"\n")
	write("fix/.git", "gitdir: "+filepath.Join(root, ".git/worktrees/fix")+"\n")
	write(".git/worktrees/near/gitdir", "../../../near/.git\n")
	write("near/.git", "gitdir: ../.git/worktrees/near\n")
	write(".git/modules/worktrees/sub/HEAD", "ref: refs/heads/main\n")
	write("sub/.git", "gitdir: ../.git/modules/worktrees/sub\n")
	write("copied/.git", "gitdir: ../.git/worktrees/fix\n")
	write("plain/Dockerfile", "FROM alpine\n")
	for dir, want := range map[string]bool{"fix": true, "near": true, "sub": false, "copied": false, "plain": false} {
		if got := isWorktree(filepath.Join(root, dir)); got != want {
			t.Errorf("isWorktree(%s) = %v, want %v", dir, got, want)
		}
	}
}

func TestNamedAfterDockerfile(t *testing.T) {
	for name, want := range map[string]bool{
		"Dockerfile.prod": true, "dockerfile.go": true, "Dockerfile": false,
		"requirements-dockerfile.txt": false, "dockerfile-requirements.txt": false,
	} {
		if got := namedAfterDockerfile(name); got != want {
			t.Errorf("namedAfterDockerfile(%s) = %v, want %v", name, got, want)
		}
	}
}
