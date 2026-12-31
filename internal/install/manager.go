package install

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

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
	{"Cargo.lock", Manager{"cargo", api.EcoCargo, []string{"add"}}},
	{"composer.lock", Manager{"composer", api.EcoComposer, []string{"require"}}},
	{"package.json", Manager{"npm", api.EcoNPM, []string{"install"}}},
	{"pyproject.toml", Manager{"uv", api.EcoPyPI, []string{"add"}}},
	{"Cargo.toml", Manager{"cargo", api.EcoCargo, []string{"add"}}},
	{"composer.json", Manager{"composer", api.EcoComposer, []string{"require"}}},
}

// ErrNoManager: nothing in the directory says how packages are installed there.
var ErrNoManager = errors.New("no package.json, pyproject.toml, Cargo.toml, composer.json or lock file here, so scg does not know how to install; use --dry-run to only check")

// Detect finds the package manager of the project in dir, of one ecosystem or,
// if eco is empty, of the only one there is that takes names of this form: only PHP
// packages are called vendor/name.
func Detect(dir string, eco api.Ecosystem, names ...string) (Manager, error) {
	dirs := repo.Upwards(dir)
	var found []Manager
	away := map[api.Ecosystem]int{} // how many directories up the nearest file lies
	for _, m := range managers {
		at := slices.IndexFunc(dirs, func(d string) bool {
			info, err := os.Stat(filepath.Join(d, m.file))
			return err == nil && info.Mode().IsRegular()
		})
		if at < 0 || eco != "" && m.Ecosystem != eco {
			continue
		}
		nearest, seen := away[m.Ecosystem]
		if !seen {
			found, nearest = append(found, m.Manager), at
		}
		away[m.Ecosystem] = min(nearest, at)
	}
	if fits := slices.DeleteFunc(slices.Clone(found), func(m Manager) bool {
		return slices.ContainsFunc(names, func(n string) bool {
			return (m.Ecosystem == api.EcoComposer) != composerName.MatchString(parseComposer(n).Name)
		})
	}); len(fits) > 0 {
		found = fits
	}
	nearest := len(dirs)
	for _, m := range found {
		nearest = min(nearest, away[m.Ecosystem])
	}
	found = slices.DeleteFunc(found, func(m Manager) bool { return away[m.Ecosystem] > nearest })
	switch len(found) {
	case 0:
		return Manager{}, ErrNoManager
	case 1:
		return found[0], nil
	}
	var which []string
	for _, m := range found {
		which = append(which, "--ecosystem "+string(m.Ecosystem))
	}
	return Manager{}, errors.New("this project has packages of several kinds; say which with " + strings.Join(which, " or "))
}

// Args are the arguments that install exactly the versions that were checked.
func (m Manager) Args(packages []Package) []string {
	args := slices.Clone(m.add)
	for _, p := range packages {
		switch {
		case m.Name == "cargo": // without the = it is the lowest version
			args = append(args, p.Name+"@="+p.Version)
		case m.Name == "composer":
			args = append(args, p.Name+":"+p.Version)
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
