package parser

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// GoSumParser reads go.sum, go.work.sum and go.tool.sum, the usual name beside a
// module file for tools, in which Go keeps the hashes of the
// modules a build takes code from. go.mod is not needed beside it: a module it
// replaces by another stands here under that other name, and one replaced by a
// directory does not stand here.
type GoSumParser struct{}

// NewGoSumParser creates a parser for Go's checksum files.
func NewGoSumParser() *GoSumParser { return &GoSumParser{} }

// Supports reports whether this parser handles the given file path.
func (p *GoSumParser) Supports(path string) bool {
	base := filepath.Base(path)
	return base == "go.sum" || base == "go.work.sum" || base == "go.tool.sum"
}

var (
	goModulePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*(/[A-Za-z0-9._~-]+)*$`)
	goVersionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
	goHashPattern    = regexp.MustCompile(`^h1:[A-Za-z0-9+/]{43}=$`)
	hexPattern       = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

// Parse extracts the modules whose code Go verifies. Those of which only go.mod was
// read, to choose the versions, are no dependencies: go build refuses to take code
// from a module without a hash of it, unless told to add it (-mod=mod).
func (p *GoSumParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	wf := &WorkflowFile{Path: path, Type: "go"}
	seen := map[string]bool{}
	number := 0
	for line := range bytes.Lines(content) {
		number++
		fields := strings.Fields(string(line))
		switch {
		case len(fields) == 0:
			continue
		case len(fields) != 3: // go refuses such a file too: a merge conflict, for one
			return nil, fmt.Errorf("parse %s: line %d is not a module, a version and a hash", path, number)
		}
		name, version, hash := fields[0], fields[1], fields[2]
		if strings.HasSuffix(version, "/go.mod") {
			continue
		}
		reference := name + "@" + version
		if key := reference + " " + hash; seen[key] {
			continue
		} else {
			seen[key] = true
		}
		switch {
		case !goModulePattern.MatchString(name) || !goVersionPattern.MatchString(version):
			wf.unsupported("go_module", reference, "not the name and version of a Go module")
		case !goHashPattern.MatchString(hash):
			wf.unsupported("go_module", reference, "its hash has a form scg does not know, so there is nothing to compare")
		default:
			wf.Tools = append(wf.Tools, ToolRef{
				Ecosystem: "go_module", Reference: reference, Name: name, Version: version, Integrity: hash,
				StepName: "dependencies", JobName: "go-mod-download",
			})
		}
	}
	wf.finish("go-mod-download")
	return wf, nil
}

// OtherDigest returns a digest that a lock file accepts of a package and that is not
// among the published ones, empty if there is none or the two cannot be compared.
// npm installs a file that matches any digest it is given.
func OtherDigest(demanded, published string) string {
	if goHashPattern.MatchString(published) {
		if goHashPattern.MatchString(demanded) && demanded != published {
			return demanded
		}
		return ""
	}
	if hexPattern.MatchString(published) { // a crate's checksum, the commit of a PHP package
		if hexPattern.MatchString(demanded) && demanded != published {
			return demanded
		}
		return ""
	}
	known := SHA512Digests(published)
	if len(known) == 0 {
		return ""
	}
	for _, digest := range SHA512Digests(demanded) {
		if !slices.Contains(known, digest) {
			return digest
		}
	}
	return ""
}
