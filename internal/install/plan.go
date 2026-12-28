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

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/repo"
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
}

// ErrNoPlan: the package manager cannot say beforehand what it would do.
var ErrNoPlan = errors.New("cannot say beforehand what it would install here")

// planned are the managers that write a lock file without installing.
var planned = map[string]struct {
	lock  string
	files []string
	args  []string
}{
	"npm":  {"package-lock.json", []string{"package.json", "package-lock.json", ".npmrc"}, []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}},
	"pnpm": {"pnpm-lock.yaml", []string{"package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc"}, []string{"--lockfile-only", "--ignore-scripts"}},
}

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
	}
	before, err := readLock(work, how.lock)
	if err != nil {
		return Plan{}, err
	}
	cmd := exec.CommandContext(ctx, m.Name, append(m.Args(packages), how.args...)...)
	cmd.Dir = work
	if out, err := cmd.CombinedOutput(); err != nil {
		return Plan{}, fmt.Errorf("%s could not say what it would install: %s", m.Name, firstLine(out))
	}
	after, err := readLock(work, how.lock)
	if err != nil {
		return Plan{}, err
	}
	return compare(before, after, packages), nil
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
	for _, d := range repo.Upwards(dir)[1:] {
		if _, err := os.Stat(filepath.Join(d, lock)); err == nil {
			return false
		}
	}
	return true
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
		p.Integrity, p.Address = t.Integrity, t.Address
		out = append(out, p)
	}
	for _, u := range file.Unsupported {
		out = append(out, Package{Ecosystem: api.EcoNPM, Raw: u.Raw, Unclear: u.Reason})
	}
	return out, nil
}

func compare(before, after, named []Package) Plan {
	var plan Plan
	for _, n := range named {
		i := slices.IndexFunc(after, func(p Package) bool { return p.Unclear == "" && p.Reference() == n.Reference() })
		if i < 0 {
			n.Unclear = "would not come from the public registry in this project"
		} else {
			n.Integrity, n.Address = after[i].Integrity, after[i].Address
		}
		plan.Named = append(plan.Named, n)
	}
	for _, p := range after {
		if !slices.Contains(before, p) && !slices.ContainsFunc(plan.Named, func(n Package) bool {
			return n.Reference() == p.Reference() && n.Integrity == p.Integrity && n.Address == p.Address
		}) {
			plan.Brought = append(plan.Brought, p)
		}
	}
	return plan
}

func firstLine(out []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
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
	dirs := repo.Upwards(dir)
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
