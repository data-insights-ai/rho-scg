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

	before, after map[string][]byte // package.json and the lock file
}

// ErrNoPlan: the package manager cannot say beforehand what it would do.
var ErrNoPlan = errors.New("cannot say beforehand what it would install here")

// planned are the managers that write a lock file without installing.
var planned = map[string]struct {
	lock  string
	files []string
	args  []string
	// install does what the lock file says, and refuses files with other digests.
	install []string
}{
	"npm": {"package-lock.json", []string{"package.json", "package-lock.json", ".npmrc"}, []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}, []string{"install", "--package-lock"}}, // also where .npmrc turns the lock file off

	"pnpm": {"pnpm-lock.yaml", []string{"package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc"}, []string{"--lockfile-only", "--ignore-scripts"}, []string{"install", "--frozen-lockfile"}},
}

// waitDelay is how long the output of a package manager is read after it ended or
// was stopped: what it started may live on and keep the pipe open.
const waitDelay = 2 * time.Second

// Plan has the package manager write a lock file in a copy of the project and
// says what is new in it. Only the lock file tells where a package comes from:
// one from any address may call itself by a known name.
func (m Manager) Plan(ctx context.Context, dir string, packages []Package) (Plan, error) {
	how, ok := planned[m.Name]
	if !ok || !standsAlone(dir, how.lock) {
		return Plan{}, fmt.Errorf("%s %w", m.Name, ErrNoPlan)
	}
	work, err := os.MkdirTemp("", "scg-plan-")
	if err != nil {
		return Plan{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	plan := Plan{before: map[string][]byte{}, after: map[string][]byte{}}
	for _, name := range how.files {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(work, name), data, 0o600) // .npmrc may hold a token
		}
		if err != nil {
			return Plan{}, err
		}
		plan.before[name] = data
	}
	before, err := readLock(work, how.lock)
	if err != nil {
		return Plan{}, err
	}
	cmd := exec.CommandContext(ctx, m.Name, append(m.Args(packages), how.args...)...)
	cmd.Dir = work
	cmd.WaitDelay = waitDelay
	if out, err := cmd.CombinedOutput(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return Plan{}, fmt.Errorf("%s could not say what it would install: %s", m.Name, reason(out))
	}
	after, err := readLock(work, how.lock)
	if err != nil {
		return Plan{}, err
	}
	for _, name := range []string{"package.json", how.lock} {
		if plan.after[name], err = os.ReadFile(filepath.Join(work, name)); err != nil {
			return Plan{}, fmt.Errorf("%s wrote no %s: %w", m.Name, name, err)
		}
	}
	plan.compare(before, after, packages)
	return plan, nil
}

// Install installs what was planned: it puts the lock file that was checked into
// the project, so that the package manager refuses any other file. If it fails the
// two files are as before, unless somebody else changed them meanwhile.
func (m Manager) Install(ctx context.Context, dir string, plan Plan) error {
	for name := range plan.after {
		now, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if !bytes.Equal(now, plan.before[name]) {
			return fmt.Errorf("%s changed while it was checked; nothing was installed", name)
		}
	}
	err := plan.replace(dir, plan.before, plan.after)
	if err == nil {
		err = m.Run(ctx, dir, m.PlannedArgs())
	}
	if err != nil {
		return errors.Join(err, plan.replace(dir, plan.after, plan.before))
	}
	return nil
}

// PlannedArgs are the arguments that install what the lock file says.
func (m Manager) PlannedArgs() []string { return planned[m.Name].install }

// replace turns the files of from into those of to. One that is neither is left
// alone: somebody wrote it in the meantime. A failure keeps no other file back.
func (p Plan) replace(dir string, from, to map[string][]byte) error {
	var failed []error
	for name := range p.after {
		path := filepath.Join(dir, name)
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
	out := make([]Package, 0, len(file.Tools))
	for _, t := range file.Tools {
		p := parseNPM(t.Reference)
		p.Integrity, p.Address, p.Public = t.Integrity, t.Address, parser.PublicNPM(t.Host)
		out = append(out, p)
	}
	for _, u := range file.Unsupported {
		out = append(out, Package{Ecosystem: api.EcoNPM, Raw: u.Raw, Unclear: u.Reason})
	}
	for _, e := range file.Unclear {
		out = append(out, Package{Ecosystem: api.EcoNPM, Raw: e.Raw, Unclear: e.Reason, Entry: e})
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
