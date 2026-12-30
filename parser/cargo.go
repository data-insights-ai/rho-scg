package parser

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// CargoLockParser reads Cargo.lock, which has the checksum of every crate Cargo
// downloads. Cargo compares each with it, also a vendored one.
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

// Parse extracts the crates that come from crates.io. One without a source is part of
// the project or lies beside it.
func (p *CargoLockParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	var lock map[string]any
	if err := decodeTOML(content, &lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	packages, ok := tomlTables(lock["package"])
	if !ok {
		return nil, fmt.Errorf("parse %s: package is not a list of tables", path)
	}
	metadata, _ := lock["metadata"].(map[string]any) // has the checksums in files of before 2020
	wf := &WorkflowFile{Path: path, Type: "cargo"}
	seen := map[string]bool{}
	for _, pkg := range packages {
		name, _ := pkg["name"].(string)
		version, _ := pkg["version"].(string)
		source, isText := pkg["source"].(string)
		if name == "" {
			return nil, fmt.Errorf("parse %s: a package without a name", path)
		}
		if pkg["source"] == nil {
			continue
		}
		checksum := ""
		for _, written := range []any{pkg["checksum"], metadata[fmt.Sprintf("checksum %s %s (%s)", name, version, source)]} {
			text, isText := written.(string)
			switch {
			case written == nil:
				continue
			case !isText || checksum != "" && checksum != text:
				return nil, fmt.Errorf("parse %s: the checksum of %s %s is not clear", path, name, version)
			}
			checksum = text
		}
		if key := name + " " + version + " " + source + " " + checksum; seen[key] {
			continue
		} else {
			seen[key] = true
		}
		switch {
		case !isText || !slices.Contains(cratesIO, source):
			wf.unsupported("cargo", name+" "+version+" "+fmt.Sprint(pkg["source"])+" "+checksum, "not from crates.io (another registry or version control), so it cannot be compared with it")
		case checksum != "" && !sha256Pattern.MatchString(checksum):
			wf.uncheckedPublic("cargo", name, name+" "+version+" "+checksum, "its checksum has a form scg does not know, so there is nothing to compare")
		case !crateNamePattern.MatchString(name) || !crateVersionPattern.MatchString(version):
			wf.uncheckedPublic("cargo", name, name+" "+version+" "+checksum, "not the name and version of a crate")
		case checksum == "":
			wf.uncheckedPublic("cargo", name, name+" "+version, "the lock file states no checksum of it, so Cargo takes any file")
		default:
			wf.Tools = append(wf.Tools, ToolRef{
				Ecosystem: "cargo", Reference: name + "@" + version, Name: name, Version: version, Integrity: checksum,
				StepName: "dependencies", JobName: "cargo-fetch",
			})
		}
	}
	wf.finish("cargo-fetch")
	return wf, nil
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
