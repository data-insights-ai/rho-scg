package install

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/parser"
)

// Plan is what an install would do, read from the lock file the package manager
// writes for it.
type Plan struct {
	// Named are the packages that were asked for, in their order, with the file
	// that would be installed.
	Named []Package
	// Brought are the others the install would add or change.
	Brought []Package

	// before and after are the files the package manager writes, by their path in root.
	root          string
	before, after map[string][]byte
}

// ErrNoPlan: the package manager cannot say beforehand what it would do.
var ErrNoPlan = errors.New("cannot say beforehand what it would install here")

// planner is how a manager writes a lock file without installing.
type planner struct {
	lock string
	// root is the directory with the lock file of the project in dir, false if there
	// is something a copy would lack.
	root func(dir string) (string, bool)
	// files are copied; copy does it where they are not known beforehand.
	files []string
	copy  func(root, work string) error
	// manifest is written beside the lock file, in the project's own directory.
	manifest string
	// args follow those that name the packages; write does it where one command is
	// not enough, in dir below root.
	args  []string
	write func(ctx context.Context, m Manager, dir, root string, packages []Package) error
	// install does what the lock file says, and refuses files with other digests.
	install []string
}

var planned = map[string]planner{
	"npm": {
		lock: "package-lock.json", root: alone("package-lock.json"), files: []string{"package.json", "package-lock.json", ".npmrc"}, manifest: "package.json",
		args:    []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"},
		install: []string{"install", "--package-lock"}, // also where .npmrc turns the lock file off
	},
	"pnpm": {
		lock: "pnpm-lock.yaml", root: alone("pnpm-lock.yaml"), files: []string{"package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc"}, manifest: "package.json",
		args: []string{"--lockfile-only", "--ignore-scripts"}, install: []string{"install", "--frozen-lockfile"},
	},
	"cargo": {
		lock: "Cargo.lock", root: cargoRoot, copy: cargoCopy, manifest: "Cargo.toml", write: cargoLock, install: []string{"fetch", "--locked"},
	},
	"composer": {
		lock: "composer.lock", root: composerRoot, files: []string{"composer.json", "composer.lock", "auth.json"}, manifest: "composer.json",
		args: []string{"--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}, install: []string{"install"},
	},
}

// waitDelay is how long the output of a package manager is read after it ended or
// was stopped: what it started may live on and keep the pipe open.
const waitDelay = 2 * time.Second

// Plan has the package manager write a lock file in a copy of the project and
// says what is new in it. Only the lock file tells where a package comes from:
// one from any address may call itself by a known name.
func (m Manager) Plan(ctx context.Context, dir string, packages []Package) (Plan, error) {
	how, ok := planned[m.Name]
	dir = above(dir)[0]
	root := dir
	if ok {
		root, ok = how.root(dir)
	}
	if !ok {
		return Plan{}, fmt.Errorf("%s %w", m.Name, ErrNoPlan)
	}
	below, err := relative(root, dir)
	if err != nil {
		return Plan{}, err
	}
	work, err := os.MkdirTemp("", "scg-plan-")
	if err != nil {
		return Plan{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	if how.copy != nil {
		err = how.copy(root, work)
	} else {
		err = copyFiles(root, work, how.files)
	}
	if err != nil {
		return Plan{}, err
	}
	written := []string{filepath.Join(below, how.manifest), how.lock}
	plan := Plan{root: root}
	if plan.before, err = readFiles(work, written); err != nil {
		return Plan{}, err
	}
	before, err := readLock(work, how.lock)
	if err != nil {
		return Plan{}, err
	}
	if how.write != nil {
		err = how.write(ctx, m, filepath.Join(work, below), work, packages)
	} else {
		err = m.output(ctx, work, append(m.Args(packages), how.args...))
	}
	if err != nil {
		return Plan{}, err
	}
	after, err := readLock(work, how.lock)
	if err != nil {
		return Plan{}, err
	}
	if plan.after, err = readFiles(work, written); err != nil {
		return Plan{}, err
	}
	for _, name := range written {
		if plan.after[name] == nil {
			return Plan{}, fmt.Errorf("%s wrote no %s", m.Name, name)
		}
	}
	plan.compare(before, after, packages)
	return plan, nil
}

func relative(root, dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if root, err = filepath.Abs(root); err != nil {
		return "", err
	}
	return filepath.Rel(root, abs)
}

func copyFiles(from, to string, names []string) error {
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(from, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(to, name), data, 0o600) // .npmrc and auth.json may hold a token
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// readFiles reads those of names that are there.
func readFiles(dir string, names []string) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[name] = append([]byte{}, data...)
	}
	return out, nil
}

// output runs the manager and has its error say why it failed.
func (m Manager) output(ctx context.Context, dir string, args []string) error {
	cmd := exec.CommandContext(ctx, m.Name, args...)
	cmd.Dir = dir
	cmd.WaitDelay = waitDelay
	out, err := cmd.CombinedOutput()
	switch {
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
		return nil
	case len(out) == 0:
		return fmt.Errorf("%s could not say what it would install: %w", m.Name, err)
	}
	return fmt.Errorf("%s could not say what it would install: %s", m.Name, reason(out))
}

// Install installs what was planned: it puts the lock file that was checked into
// the project, so that the package manager refuses any other file. If it fails the
// two files are as before, unless somebody else changed them meanwhile.
func (m Manager) Install(ctx context.Context, dir string, plan Plan) error {
	for name := range plan.after {
		now, err := os.ReadFile(filepath.Join(plan.root, name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if !bytes.Equal(now, plan.before[name]) {
			return fmt.Errorf("%s changed while it was checked; nothing was installed", name)
		}
	}
	err := plan.replace(plan.before, plan.after)
	if err == nil {
		err = m.Run(ctx, dir, m.PlannedArgs())
	}
	if err != nil {
		return errors.Join(err, plan.replace(plan.after, plan.before))
	}
	return nil
}

// PlannedArgs are the arguments that install what the lock file says.
func (m Manager) PlannedArgs() []string { return planned[m.Name].install }

// replace turns the files of from into those of to. One that is neither is left
// alone: somebody wrote it in the meantime. A failure keeps no other file back.
func (p Plan) replace(from, to map[string][]byte) error {
	var failed []error
	for name := range p.after {
		path := filepath.Join(p.root, name)
		now, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failed = append(failed, err)
			continue
		}
		exists := err == nil
		had, expected := from[name]
		want, wanted := to[name]
		switch {
		case exists == wanted && bytes.Equal(now, want):
		case exists != expected || !bytes.Equal(now, had):
			failed = append(failed, fmt.Errorf("%s was changed by somebody else meanwhile and is left as it is", name))
		case !wanted:
			failed = append(failed, os.Remove(path))
		default:
			failed = append(failed, os.WriteFile(path, want, 0o644)) //nolint:gosec // as the package manager writes it
		}
	}
	return errors.Join(failed...)
}

func alone(lock string) func(string) (string, bool) {
	return func(dir string) (string, bool) { return dir, standsAlone(dir, lock) }
}

// standsAlone: a member of a workspace has its lock file further up, and its
// siblings are not in the copy. Nor are files that change what is installed.
func standsAlone(dir, lock string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return false
	}
	var file struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(data, &file) != nil || file.Workspaces != nil || besides.Match(data) {
		return false
	}
	if data, err := os.ReadFile(filepath.Join(dir, "pnpm-workspace.yaml")); err == nil && bytes.Contains(data, []byte("packages:")) {
		return false
	}
	for _, name := range []string{"npm-shrinkwrap.json", ".pnpmfile.cjs", ".pnpmfile.mjs"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return false
		}
	}
	for _, d := range above(dir)[1:] {
		for _, name := range []string{lock, "pnpm-workspace.yaml"} {
			if _, err := os.Stat(filepath.Join(d, name)); err == nil {
				return false
			}
		}
		if data, err := os.ReadFile(filepath.Join(d, "package.json")); err == nil && bytes.Contains(data, []byte(`"workspaces"`)) {
			return false
		}
	}
	return true
}

// above is dir and every directory above it. The package managers look for a
// workspace that far, whether there is a repository or not.
func above(dir string) []string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return []string{dir}
	}
	// The programs see the directory itself, not the link somebody went through.
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	out := []string{abs}
	for d := abs; filepath.Dir(d) != d; {
		d = filepath.Dir(d)
		out = append(out, d)
	}
	return out
}

// besides are dependencies that lie next to the project, not in the copy.
var besides = regexp.MustCompile(`:\s*"(file|link|portal|workspace|catalog):|:\s*"\.{0,2}/`)

func readLock(dir, name string) ([]Package, error) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	file, err := parser.ForFile(name).Parse(name, data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	eco := api.EcoNPM
	switch name {
	case "Cargo.lock":
		eco = api.EcoCargo
	case "composer.lock":
		eco = api.EcoComposer
	}
	out := make([]Package, 0, len(file.Tools))
	for _, t := range file.Tools {
		p := Package{Ecosystem: eco, Raw: t.Reference, Name: t.Name, Version: t.Version}
		if eco == api.EcoNPM {
			p = parseNPM(t.Reference)
			p.Public = parser.PublicNPM(t.Host)
		}
		p.Integrity, p.Address = t.Integrity, t.Address
		out = append(out, p)
	}
	for _, u := range file.Unsupported {
		out = append(out, Package{Ecosystem: eco, Raw: u.Raw, Unclear: u.Reason})
	}
	for _, e := range file.Unclear {
		out = append(out, Package{Ecosystem: eco, Raw: e.Raw, Unclear: e.Reason, Entry: e})
	}
	return out, nil
}

func (p *Plan) compare(before, after, named []Package) {
	for _, n := range named {
		i := slices.IndexFunc(after, func(p Package) bool { return p.Unclear == "" && p.Reference() == n.Reference() })
		if i < 0 {
			n.Unclear = "would not come from the public registry in this project"
		} else {
			n.Integrity, n.Address, n.Public = after[i].Integrity, after[i].Address, after[i].Public
		}
		p.Named = append(p.Named, n)
	}
	type file struct {
		reference, integrity, address string
		public                        bool
	}
	fileOf := func(q Package) file { return file{q.Reference(), q.Integrity, q.Address, q.Public} }
	had, isNamed := map[Package]bool{}, map[file]bool{}
	for _, q := range before {
		had[q] = true
	}
	for _, n := range p.Named {
		isNamed[fileOf(n)] = true
	}
	for _, q := range after {
		if !had[q] && !isNamed[fileOf(q)] {
			p.Brought = append(p.Brought, q)
		}
	}
}

// reason is the line of a package manager that names the error. Names that a
// publisher chose may stand in it.
func reason(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	line := lines[0]
	if i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(strings.ToUpper(l), "ERR") }); i >= 0 {
		line = lines[i]
	}
	if i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "  Problem ") }); i >= 0 && i+1 < len(lines) { // of Composer
		line = strings.TrimLeft(lines[i+1], " -")
	}
	line = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, line)
	return strings.ToValidUTF8(line[:min(len(line), 300)], "")
}

// setting is a line that names a registry, in the files of npm, yarn, bun, uv,
// poetry and pip.
var setting = regexp.MustCompile(`(?im)^[^#;\n]*(registr(y|ies)["']?\s*[=:]|registry\s+"|index-url|index_url|find-links|find_links|npmRegistryServer|\[install\.scopes|\[\[?tool\.(uv\.(index|sources)|poetry\.source)|\[\[index)[^\n]*`)

var (
	address = regexp.MustCompile(`(?i)[a-z+]+://[^\s"',]*`)
	public  = regexp.MustCompile(`(?i)^https?://(registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org)(/|$)`)
)

var comment = regexp.MustCompile(`\s[#;].*$`)

// onlyPublic: it names addresses, and all of them are public registries.
func onlyPublic(value string) bool {
	found := address.FindAllString(value, -1)
	return len(found) > 0 && !slices.ContainsFunc(found, func(a string) bool { return !public.MatchString(a) })
}

// Elsewhere says which setting may have the packages come from another registry
// than the public one, empty if there is none.
func Elsewhere(dir string, packages []Package) string {
	if len(packages) == 0 {
		return ""
	}
	eco := packages[0].Ecosystem
	switch eco {
	case api.EcoCargo:
		return cargoElsewhere(dir)
	case api.EcoComposer:
		return composerElsewhere(dir)
	}
	files := []string{".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "pnpm-workspace.yaml", "rc", "config.yaml"}
	if eco == api.EcoPyPI {
		files = []string{"pyproject.toml", "uv.toml", "pip.conf"}
	}
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		python := strings.HasPrefix(strings.ToLower(name), "pip_") || strings.HasPrefix(strings.ToLower(name), "uv_")
		if indexVariable.MatchString(name) && python == (eco == api.EcoPyPI) && value != "" && !onlyPublic(value) {
			return "the variable " + name
		}
	}
	dirs := above(dir)
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, home, filepath.Join(home, ".config", "uv"), filepath.Join(home, ".config", "pip"), filepath.Join(home, ".pip"),
			filepath.Join(home, ".config", "pnpm"), filepath.Join(home, "Library", "Preferences", "pnpm"), filepath.Join(home, "Library", "Application Support", "pip"))
	}
	for _, d := range dirs {
		for _, name := range files {
			data, err := os.ReadFile(filepath.Join(d, name))
			if err != nil {
				continue
			}
			lines := setting.FindAllString(string(data), -1)
			// Each setting has to name a public registry on its own line. A value may
			// go on over the next lines, in every format but that of npm, so there no
			// other address may stand in the file at all.
			if len(lines) > 0 && name != ".npmrc" && name != "rc" && !onlyPublic(string(data)) {
				return filepath.Join(d, name)
			}
			for _, line := range lines {
				scope, _, scoped := strings.Cut(strings.TrimSpace(line), ":registry")
				if scoped && strings.HasPrefix(scope, "@") && !slices.ContainsFunc(packages, func(p Package) bool { return strings.HasPrefix(p.Name, scope+"/") }) {
					continue
				}
				if !onlyPublic(comment.ReplaceAllString(line, "")) {
					return filepath.Join(d, name)
				}
			}
		}
	}
	return ""
}
