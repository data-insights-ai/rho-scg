package install

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/repo"
)

// Manager is the package manager of a project.
type Manager struct {
	Name      string
	Ecosystem api.Ecosystem
	add       []string // the words before the packages
}

// managers by the file that shows a project uses them, the lock files first:
// in a monorepo they lie further up than the package.json next to one.
var managers = []struct {
	file string
	Manager
}{
	{"pnpm-lock.yaml", Manager{"pnpm", api.EcoNPM, []string{"add"}}},
	{"yarn.lock", Manager{"yarn", api.EcoNPM, []string{"add"}}},
	{"bun.lock", Manager{"bun", api.EcoNPM, []string{"add"}}},
	{"bun.lockb", Manager{"bun", api.EcoNPM, []string{"add"}}},
	{"package-lock.json", Manager{"npm", api.EcoNPM, []string{"install"}}},
	{"uv.lock", Manager{"uv", api.EcoPyPI, []string{"add"}}},
	{"poetry.lock", Manager{"poetry", api.EcoPyPI, []string{"add"}}},
	{"package.json", Manager{"npm", api.EcoNPM, []string{"install"}}},
	{"pyproject.toml", Manager{"uv", api.EcoPyPI, []string{"add"}}},
}

// ErrNoManager: nothing in the directory says how packages are installed there.
var ErrNoManager = errors.New("no package.json, pyproject.toml or lock file here, so scg does not know how to install; use --dry-run to only check")

// Detect finds the package manager of the project in dir, of one ecosystem or,
// if eco is empty, of the only one there is.
func Detect(dir string, eco api.Ecosystem) (Manager, error) {
	dirs := repo.Upwards(dir)
	var found []Manager
	for _, m := range managers {
		if eco != "" && m.Ecosystem != eco || slices.ContainsFunc(found, func(f Manager) bool { return f.Ecosystem == m.Ecosystem }) {
			continue
		}
		if slices.ContainsFunc(dirs, func(d string) bool {
			info, err := os.Stat(filepath.Join(d, m.file))
			return err == nil && info.Mode().IsRegular()
		}) {
			found = append(found, m.Manager)
		}
	}
	switch len(found) {
	case 0:
		return Manager{}, ErrNoManager
	case 1:
		return found[0], nil
	}
	return Manager{}, errors.New("this project has npm and Python packages; say which with --ecosystem npm or --ecosystem pypi")
}

// Args are the arguments that install exactly the versions that were checked.
func (m Manager) Args(packages []Package) []string {
	args := slices.Clone(m.add)
	for _, p := range packages {
		switch {
		case m.Name == "uv":
			args = append(args, p.Name+p.Extras+"=="+p.Version)
		case p.Alias != "":
			args = append(args, p.Alias+"@npm:"+p.Reference())
		default:
			args = append(args, p.Name+p.Extras+"@"+p.Version)
		}
	}
	return args
}

// Run installs, with the terminal of the caller.
func (m Manager) Run(ctx context.Context, dir string, args []string) error {
	cmd := exec.CommandContext(ctx, m.Name, args...)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
