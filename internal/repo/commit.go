package repo

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var commitID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// Commit is what is checked out where dir lies: by .git, without running git,
// else by the variables of GitHub Actions and GitLab. Empty if nothing says it.
func Commit(dir string) string {
	dirs := Upwards(dir)
	for _, id := range []string{checkedOut(gitDirs(dirs[len(dirs)-1])), os.Getenv("GITHUB_SHA"), os.Getenv("CI_COMMIT_SHA")} {
		if commitID.MatchString(id) {
			return id
		}
	}
	return ""
}

func checkedOut(own, common string) string {
	head := readLine(filepath.Join(own, "HEAD"))
	ref, onBranch := strings.CutPrefix(head, "ref: ")
	if !onBranch {
		return head
	}
	if !filepath.IsLocal(ref) {
		return ""
	}
	if id := readLine(filepath.Join(common, ref)); id != "" {
		return id
	}
	packed, _ := os.ReadFile(filepath.Join(common, "packed-refs"))
	for line := range strings.Lines(string(packed)) {
		if id, name, _ := strings.Cut(strings.TrimSpace(line), " "); name == ref {
			return id
		}
	}
	return ""
}

func readLine(path string) string {
	raw, _ := os.ReadFile(path)
	return strings.TrimSpace(string(raw))
}
