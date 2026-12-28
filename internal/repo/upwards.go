package repo

import (
	"os"
	"path/filepath"
)

// Upwards is dir and the directories above it up to the root of its repository.
// Outside a repository it is dir alone: what lies above belongs to others.
func Upwards(dir string) []string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return []string{dir}
	}
	var out []string
	for d := abs; ; d = filepath.Dir(d) {
		out = append(out, d)
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return out
		}
		if filepath.Dir(d) == d {
			return []string{abs}
		}
	}
}
