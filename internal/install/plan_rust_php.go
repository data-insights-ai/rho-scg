package install

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/parser"
)

// maxCopied is how many files of a Rust project are copied at most, almost all of
// them empty.
const maxCopied = 20_000

var (
	workspaceTable = regexp.MustCompile(`(?m)^\s*\[\s*workspace\b`)
	cratePath      = regexp.MustCompile(`\bpath\s*=\s*["']([^"']+)["']`)
	projectFile    = regexp.MustCompile(`^(Cargo\.(toml|lock)|rust-toolchain(\.toml)?)$`)
)

// cargoRoot is the directory with the Cargo.lock of the crate in dir, false if a copy
// of the project would not say what is installed.
func cargoRoot(dir string) (root string, ok bool) {
	dirs := above(dir)
	if _, err := os.Stat(filepath.Join(dirs[0], "Cargo.toml")); err != nil || cargoSettings(dir) != "" {
		return "", false
	}
	root = dirs[0]
	for _, d := range dirs {
		if data, err := os.ReadFile(filepath.Join(d, "Cargo.toml")); err == nil && workspaceTable.Match(data) {
			if root = d; d != dirs[0] && strings.Contains(string(data), "exclude") {
				return "", false // it may be one the workspace leaves out
			}
			break
		}
	}
	return root, true
}

// cargoCopy copies what Cargo reads to tell what it would install: the manifests, the
// lock file, and of the sources only that they exist.
func cargoCopy(root, work string) error {
	copied := 0
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (name == "target" || name == "node_modules" || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		isProject := projectFile.MatchString(name)
		if !d.Type().IsRegular() || !isProject && filepath.Ext(name) != ".rs" {
			return nil
		}
		if copied++; copied > maxCopied {
			return fmt.Errorf("cargo %w: the project is too large to copy", ErrNoPlan)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		var data []byte
		if isProject {
			if data, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		// Rustup would start the cargo in a directory that such a file names.
		if strings.HasPrefix(name, "rust-toolchain") && (strings.ContainsAny(string(data), "\\/") || strings.Contains(string(data), "path")) {
			return fmt.Errorf("cargo %w: the project names a toolchain of its own", ErrNoPlan)
		}
		if name == "Cargo.toml" {
			for _, m := range cratePath.FindAllSubmatch(data, -1) {
				if to := string(m[1]); filepath.IsAbs(to) || !filepath.IsLocal(filepath.Join(filepath.Dir(rel), to)) {
					return fmt.Errorf("cargo %w: a crate lies outside the project", ErrNoPlan)
				}
			}
		}
		target := filepath.Join(work, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
}

// cargoLock adds the packages and brings each to the version that was checked: cargo
// add takes a version for the lowest that will do, and locks the newest.
func cargoLock(ctx context.Context, m Manager, dir, root string, packages []Package) error {
	add := []string{"add"}
	for _, p := range packages {
		add = append(add, p.Reference())
	}
	if err := m.output(ctx, dir, add); err != nil {
		return err
	}
	if err := m.output(ctx, dir, []string{"update", "--workspace"}); err != nil {
		return err
	}
	for _, p := range packages {
		locked, err := readLock(root, "Cargo.lock")
		if err != nil {
			return err
		}
		if slices.ContainsFunc(locked, func(l Package) bool { return l.Reference() == p.Reference() }) {
			continue
		}
		i := slices.IndexFunc(locked, func(l Package) bool { return l.Name == p.Name && compatible(l.Version, p.Version) })
		if i < 0 {
			continue // compare says that it is missing
		}
		if err := m.output(ctx, dir, []string{"update", "--package", locked[i].Reference(), "--precise", p.Version}); err != nil {
			return err
		}
	}
	return nil
}

// compatible: Cargo keeps one version of a crate for all with the same first number
// that is not zero.
func compatible(a, b string) bool {
	line := func(v string) string {
		v, _, _ = strings.Cut(v, "+")
		v, _, _ = strings.Cut(v, "-")
		parts := strings.Split(v, ".")
		for i, p := range parts {
			if p != "0" {
				return strings.Join(parts[:i+1], ".")
			}
		}
		return v
	}
	return line(a) == line(b)
}

// cargoElsewhere is what may have crates come from another place than crates.io. A
// lock file shows what the project replaces; without one its manifests have to tell.
func cargoElsewhere(dir string) string {
	if where := cargoSettings(dir); where != "" {
		return where
	}
	return cargoReplaces(dir)
}

// cargoReplaces is the Cargo.toml that replaces crates, or that nobody can read.
func cargoReplaces(dir string) string {
	for _, d := range above(dir) {
		name := filepath.Join(d, "Cargo.toml")
		if data, err := os.ReadFile(name); err == nil && parser.ReadCargoManifest(data).Replaces {
			return name
		}
	}
	return ""
}

func cargoSettings(dir string) string {
	if v := os.Getenv("CARGO_REGISTRY_DEFAULT"); v != "" && v != "crates-io" {
		return "the variable CARGO_REGISTRY_DEFAULT"
	}
	places := []string{}
	for _, d := range above(dir) {
		places = append(places, filepath.Join(d, ".cargo"))
	}
	if home := os.Getenv("CARGO_HOME"); home != "" {
		places = append(places, home)
	} else if home, err := os.UserHomeDir(); err == nil {
		places = append(places, filepath.Join(home, ".cargo"))
	}
	for _, d := range places {
		for _, name := range []string{"config.toml", "config"} {
			data, err := os.ReadFile(filepath.Join(d, name))
			if err != nil {
				continue
			}
			if sources, includes := parser.CargoSources(data); sources != "" || len(includes) > 0 || cargoDefault.Match(data) {
				return filepath.Join(d, name)
			}
		}
	}
	return ""
}

// cargoDefault may match more than the setting; then scg only asks.
var cargoDefault = regexp.MustCompile(`(?m)^\s*(registry\s*\.\s*)?["']?default["']?\s*=|^\s*registry\s*=`)

// composerRoot: a repository that is a directory is not in the copy.
func composerRoot(dir string) (root string, ok bool) {
	data, err := os.ReadFile(filepath.Join(dir, "composer.json"))
	return dir, err == nil && os.Getenv("COMPOSER") == "" && !composerDirectory.Match(data)
}

var composerDirectory = regexp.MustCompile(`"type"\s*:\s*"(path|artifact)"`)

// composerElsewhere is the file that names another repository than Packagist.
func composerElsewhere(dir string) string {
	if os.Getenv("COMPOSER") != "" {
		return "the variable COMPOSER"
	}
	if _, err := os.Stat(filepath.Join(dir, "composer.json")); err != nil {
		for _, d := range above(dir)[1:] {
			name := filepath.Join(d, "composer.json")
			if _, err := os.Stat(name); err == nil {
				return name // Composer may take that project instead
			}
		}
	}
	files := []string{filepath.Join(dir, "composer.json")}
	if home := os.Getenv("COMPOSER_HOME"); home != "" {
		files = append(files, filepath.Join(home, "config.json"), filepath.Join(home, "composer.json"))
	} else if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".composer", "config.json"), filepath.Join(home, ".config", "composer", "config.json"))
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		var file struct {
			Repositories any `json:"repositories"`
		}
		if json.Unmarshal(data, &file) != nil || file.Repositories != nil && fmt.Sprint(file.Repositories) != "[]" && fmt.Sprint(file.Repositories) != "map[]" {
			return name
		}
	}
	return ""
}
