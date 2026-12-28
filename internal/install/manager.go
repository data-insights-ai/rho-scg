package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/data-insights-ai/rho-scg/api"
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
	dirs := upwards(dir)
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

// upwards is dir and the directories above it, up to the root of the repository;
// dir alone if there is none.
func upwards(dir string) []string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return []string{dir}
	}
	var out []string
	for d := abs; ; d = filepath.Dir(d) {
		out = append(out, d)
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return out
		}
		if filepath.Dir(d) == d {
			return []string{abs}
		}
	}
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

// Brings lists the packages an install would add or change, without installing
// anything. ok is false for a manager that cannot tell.
func (m Manager) Brings(ctx context.Context, dir string, packages []Package) (brought []Package, ok bool, err error) {
	if m.Name != "npm" {
		return nil, false, nil
	}
	args := append(m.Args(packages), "--dry-run", "--json", "--ignore-scripts", "--no-audit", "--no-fund")
	cmd := exec.CommandContext(ctx, "npm", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		if exit, isExit := errors.AsType[*exec.ExitError](err); isExit {
			return nil, false, fmt.Errorf("npm could not work out what it would install: %w\n%s", err, exit.Stderr)
		}
		return nil, false, err
	}
	brought, err = npmPlan(out)
	return brought, err == nil, err
}

func npmPlan(out []byte) ([]Package, error) {
	type entry struct{ Name, Version string }
	var plan struct {
		Add    []entry `json:"add"`
		Change []struct {
			To entry `json:"to"`
		} `json:"change"`
		Added int `json:"added"`
	}
	if err := json.Unmarshal(out, &plan); err != nil {
		return nil, fmt.Errorf("npm's plan: %w", err)
	}
	if plan.Added > 0 && len(plan.Add) == 0 {
		return nil, errors.New("this npm does not list what it would install; version 10 or newer does")
	}
	entries := plan.Add
	for _, c := range plan.Change {
		entries = append(entries, c.To)
	}
	var all []Package
	for _, e := range entries {
		if p := parseNPM(e.Name + "@" + e.Version); !slices.Contains(all, p) {
			all = append(all, p)
		}
	}
	return all, nil
}

// Run installs, with the terminal of the caller.
func (m Manager) Run(ctx context.Context, dir string, args []string) error {
	cmd := exec.CommandContext(ctx, m.Name, args...)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
