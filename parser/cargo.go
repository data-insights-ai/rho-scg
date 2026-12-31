package parser

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// CargoLockParser reads Cargo.lock, which has the checksum of every crate Cargo
// downloads.
type CargoLockParser struct{}

// NewCargoLockParser creates a parser for Cargo's lock file.
func NewCargoLockParser() *CargoLockParser { return &CargoLockParser{} }

// Supports reports whether this parser handles the given file path.
func (p *CargoLockParser) Supports(path string) bool { return filepath.Base(path) == "Cargo.lock" }

var (
	crateNamePattern    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	crateVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
	sha256Pattern       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// cratesIO are the names Cargo writes for crates.io.
	cratesIO = []string{"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"}
)

// Parse extracts the crates that come from crates.io. One without a source lies in the
// project or beside it, or Cargo passes the entry over and chooses a version itself: its
// name goes to LocalCrates.
func (p *CargoLockParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	var lock map[string]any
	if err := decodeTOML(content, &lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	packages, ok := tomlTables(lock["package"])
	if !ok {
		return nil, fmt.Errorf("parse %s: package is not a list of tables", path)
	}
	if lock["root"] != nil { // the project itself, before 2017; to Cargo a package like the others
		root, ok := lock["root"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("parse %s: root is not a table", path)
		}
		packages = append(packages, root)
	}
	sums, err := oldChecksums(lock, packages)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	wf := &WorkflowFile{Path: path, Type: "cargo"}
	seen, local := map[string]bool{}, map[string]bool{}
	for _, pkg := range packages {
		c, err := readCrate(pkg, sums)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if key := fmt.Sprintf("%q", c); seen[key] {
			continue
		} else {
			seen[key] = true
		}
		if c.source == "" && c.replace == "" {
			if !local[c.name] {
				local[c.name] = true
				wf.LocalCrates = append(wf.LocalCrates, c.name)
			}
			continue
		}
		wf.addCrate(c)
	}
	wf.finish("cargo-fetch")
	return wf, nil
}

type crate struct{ name, version, source, checksum, replace string }

func readCrate(pkg map[string]any, sums map[string]string) (crate, error) {
	var c crate
	for key, into := range map[string]*string{"name": &c.name, "version": &c.version, "source": &c.source, "checksum": &c.checksum, "replace": &c.replace} {
		value, isText := pkg[key].(string)
		if pkg[key] != nil && (!isText || value == "") {
			return c, fmt.Errorf("the %s of %v is not clear", key, pkg["name"])
		}
		*into = value
	}
	switch {
	case c.name == "" || c.version == "":
		return c, errors.New("a package without a name or a version")
	case c.source == "" && c.checksum != "":
		return c, fmt.Errorf("%s has a checksum but no source, so Cargo passes it over", c.name)
	case c.checksum == "":
		c.checksum = sums[c.id()]
	}
	return c, nil
}

func (c crate) id() string { return c.name + " " + c.version + " (" + c.source + ")" }

// oldChecksums returns those at the end of a file of before 2020. In any other file
// Cargo drops all checksums if there is one of these, so that nothing is compared.
func oldChecksums(lock map[string]any, packages []map[string]any) (map[string]string, error) {
	metadata, _ := lock["metadata"].(map[string]any)
	sums := map[string]string{}
	for key, value := range metadata {
		id, ok := strings.CutPrefix(key, "checksum ")
		if !ok {
			continue
		}
		sum, isText := value.(string)
		if !isText {
			return nil, fmt.Errorf("the checksum of %s is not clear", id)
		}
		sums[id] = sum
	}
	if len(sums) == 0 {
		return sums, nil
	}
	mixed := errors.New("checksums in the old form in a file of the new one: Cargo would compare none")
	if lock["version"] != nil {
		return nil, mixed
	}
	fetched, ids := map[string]bool{}, map[string]bool{}
	for _, pkg := range packages {
		replace, _ := pkg["replace"].(string)
		if pkg["checksum"] != nil || pkg["replace"] != nil && !strings.HasSuffix(replace, ")") {
			return nil, mixed
		}
		if pkg["source"] != nil {
			name := fmt.Sprint(pkg["name"], " ", pkg["version"])
			fetched[name], ids[fmt.Sprint(name, " (", pkg["source"], ")")] = true, true
		}
	}
	for id := range sums {
		if !ids[id] { // another spelling of a source replaces the checksum of the first
			return nil, fmt.Errorf("a checksum of %s, which is no package of the file", id)
		}
	}
	for _, pkg := range packages {
		dependencies, _ := pkg["dependencies"].([]any)
		for _, d := range dependencies {
			// The old form names each with its version and source.
			if edge := fmt.Sprint(d); !strings.Contains(edge, " ") || fetched[edge] {
				return nil, mixed
			}
		}
	}
	return sums, nil
}

func (wf *WorkflowFile) addCrate(c crate) {
	raw := c.name + " " + c.version
	switch {
	case c.replace != "":
		wf.unsupported("cargo", strings.TrimSpace(raw+" "+c.source+" "+c.checksum)+" replaced by "+c.replace, "Cargo.toml replaces it, so Cargo builds something else")
	case !slices.Contains(cratesIO, c.source):
		wf.unsupported("cargo", strings.TrimSpace(raw+" "+c.source+" "+c.checksum), "not from crates.io (another registry or version control), so it cannot be compared with it")
	case !crateNamePattern.MatchString(c.name) || !crateVersionPattern.MatchString(c.version):
		wf.uncheckedPublic("cargo", c.name, raw+" "+c.checksum, "not the name and version of a crate")
	case c.checksum == "":
		wf.uncheckedPublic("cargo", c.name, raw, "the lock file states no checksum of it, so Cargo takes any file")
	case !sha256Pattern.MatchString(c.checksum):
		wf.uncheckedPublic("cargo", c.name, raw+" "+c.checksum, "its checksum has a form scg does not know, so there is nothing to compare")
	default:
		wf.Tools = append(wf.Tools, ToolRef{
			Ecosystem: "cargo", Reference: c.name + "@" + c.version, Name: c.name, Version: c.version, Integrity: c.checksum,
			StepName: "dependencies", JobName: "cargo-fetch",
		})
	}
}

// CrateName is the name of the crate a Cargo.toml describes, empty if it does not.
func CrateName(content []byte) string {
	var file map[string]any
	if decodeTOML(content, &file) != nil {
		return ""
	}
	pkg, ok := file["package"].(map[string]any)
	if !ok {
		pkg, _ = file["project"].(map[string]any) // its old name
	}
	name, _ := pkg["name"].(string)
	return name
}

// ReasonCargoSources is why CargoSources are not covered.
const ReasonCargoSources = "Cargo takes crates from another place than crates.io; copies in a directory are not compared with Cargo.lock"

// CargoInclude is another file of Cargo's configuration. Cargo passes over an optional
// one that is not there.
type CargoInclude struct {
	Path     string
	Optional bool
}

// CargoSources says what in Cargo's configuration has it take crates from elsewhere
// than Cargo.lock says, in a form that changes with it; empty if nothing does. The
// configuration goes on in the files of includes.
func CargoSources(content []byte) (sources string, includes []CargoInclude) {
	var file map[string]any
	if decodeTOML(content, &file) != nil { // a template, for one
		return "unreadable" + mark("is", string(content)), nil
	}
	for _, key := range []string{"source", "paths", "patch"} {
		if file[key] != nil {
			sources += key + mark("is", fmt.Sprint(file[key])) + " "
		}
	}
	list, isList := file["include"].([]any)
	if tables, ok := file["include"].([]map[string]any); ok {
		for _, t := range tables {
			list = append(list, t)
		}
	} else if !isList && file["include"] != nil {
		list = []any{file["include"]}
	}
	for _, entry := range list {
		optional := false
		if table, ok := entry.(map[string]any); ok {
			entry = table["path"]
			optional, _ = table["optional"].(bool)
		}
		includes = append(includes, CargoInclude{Path: fmt.Sprint(entry), Optional: optional})
	}
	return strings.TrimSpace(sources), includes
}

// finish sorts what a lock file has and names the one step that installs it.
func (wf *WorkflowFile) finish(job string) {
	wf.sortUnsupported()
	if len(wf.Tools) == 0 {
		return
	}
	slices.SortStableFunc(wf.Tools, func(a, b ToolRef) int { return strings.Compare(a.Reference, b.Reference) })
	wf.Steps = []StepDef{{Name: "dependencies", Job: job}}
}

// CargoManifest is what a Cargo.toml says about the versions Cargo takes.
type CargoManifest struct {
	// Replaces: it takes crates from elsewhere than their registry, or nobody can tell.
	Replaces bool
	// RustVersion: it names the Rust it is for, so Cargo may take older crates.
	RustVersion bool
	// Dependencies are the names under which it has some already.
	Dependencies map[string]bool
}

// ReadCargoManifest reads a Cargo.toml.
func ReadCargoManifest(content []byte) CargoManifest {
	out := CargoManifest{Dependencies: map[string]bool{}}
	var file map[string]any
	if decodeTOML(content, &file) != nil {
		out.Replaces = true
		return out
	}
	out.Replaces = file["patch"] != nil || file["replace"] != nil
	var read func(table map[string]any, depth int)
	read = func(table map[string]any, depth int) {
		out.RustVersion = out.RustVersion || table["rust-version"] != nil
		for key, value := range table {
			inner, ok := value.(map[string]any)
			switch {
			case !ok:
			case strings.HasSuffix(key, "dependencies"):
				for name := range inner {
					out.Dependencies[name] = true
				}
			case depth < 3 && slices.Contains([]string{"package", "workspace", "target"}, key), depth == 1:
				read(inner, depth+1)
			}
		}
	}
	read(file, 0)
	return out
}
