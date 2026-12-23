package parser

import (
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// PyPIRequirementsParser parses requirements.txt files to extract Python dependencies.
type PyPIRequirementsParser struct{}

// NewPyPIRequirementsParser creates a new requirements.txt parser.
func NewPyPIRequirementsParser() *PyPIRequirementsParser {
	return &PyPIRequirementsParser{}
}

// Supports reports whether this parser handles the given file path.
func (p *PyPIRequirementsParser) Supports(path string) bool {
	base := filepath.Base(path)
	if base == "requirements.txt" {
		return true
	}
	return strings.HasPrefix(base, "requirements-") && strings.HasSuffix(base, ".txt")
}

// Parse extracts Python package references from a requirements.txt file.
func (p *PyPIRequirementsParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	wf := &WorkflowFile{
		Path: path,
		Type: "pypi",
	}

	var tools []ToolRef
	unsupported := func(raw, reason string) {
		wf.Unsupported = append(wf.Unsupported, UnsupportedRef{Ecosystem: "pypi", Raw: withoutUserInfo(raw), Reason: reason})
	}

	// A backslash at the end continues the line, as pip-compile writes hashes.
	text := strings.ReplaceAll(string(content), "\r\n", "\n")
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		line = strings.TrimSpace(line)

		// Strip comments.
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			if raw, reason := p.option(line); reason != "" {
				unsupported(raw, reason)
			}
			continue
		}
		// Options of the requirement: --hash, --config-settings.
		if idx := strings.Index(line, " --"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}

		// Strip environment markers.
		if idx := strings.Index(line, " ;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			// Handle no-space markers like "pkg==1.0;python_version>="3.8"".
			candidate := strings.TrimSpace(line[:idx])
			if candidate != "" {
				line = candidate
			}
		}

		// Strip extras: requests[security] -> requests.
		if bracketIdx := strings.Index(line, "["); bracketIdx >= 0 {
			if closeIdx := strings.Index(line, "]"); closeIdx > bracketIdx {
				line = line[:bracketIdx] + line[closeIdx+1:]
			}
		}

		name, version, exact := parseVersionSpec(line)
		switch {
		case name == "":
			unsupported(line, "no package and version could be read from this requirement")
			continue
		case !exact:
			// ">=1.0" and "~=1.0" do not name the artifact pip will
			// install; recording 1.0 as the baseline would compare a
			// version nobody asked for. Say so instead.
			unsupported(line, "version range: pin with == for a baseline entry, or record a resolved requirements file")
			continue
		}

		tools = append(tools, ToolRef{
			Ecosystem: "pypi",
			Reference: normalizePyPIName(name) + "@" + version,
			Name:      normalizePyPIName(name),
			Version:   version,
		})
	}

	if len(tools) == 0 {
		return wf, nil
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Reference < tools[j].Reference
	})

	for i := range tools {
		tools[i].StepName = "dependencies"
		tools[i].JobName = "pip-install"
	}

	wf.Tools = tools
	wf.Steps = []StepDef{{
		Name:  "dependencies",
		Job:   "pip-install",
		Order: 0,
	}}

	return wf, nil
}

// option says what a pip option line leaves out of the baseline, or nothing.
func (p *PyPIRequirementsParser) option(line string) (raw, reason string) {
	name, value, _ := strings.Cut(strings.Replace(line, "=", " ", 1), " ")
	value = strings.TrimSpace(value)
	if len(name) > 2 && name[1] != '-' { // -rother.txt
		name, value = name[:2], strings.TrimSpace(name[2:]+" "+value)
	}
	switch name {
	case "-r", "--requirement":
		if filepath.Base(value) == value && p.Supports(value) {
			return "", "" // beside this one, and read itself
		}
		return line, "another requirements file, which is not read"
	case "-e", "--editable":
		return line, "not from a package index: an editable install cannot be verified against PyPI"
	case "-i", "--index-url", "--extra-index-url", "-f", "--find-links":
		if u, err := url.Parse(value); err == nil && u.Host == "pypi.org" {
			return "", ""
		}
		return line, "packages may come from another index than PyPI, which they are compared with"
	}
	return "", ""
}

// parseVersionSpec splits a requirement into its package and version and
// reports whether the version is an exact pin. Only "==" pins an artifact:
// every other operator leaves the installer a choice, and a baseline built
// from a choice compares nothing in particular.
func parseVersionSpec(line string) (name, version string, exact bool) {
	for _, op := range []string{"===", "==", "~=", ">=", "<=", "!=", ">", "<"} {
		idx := strings.Index(line, op)
		if idx < 0 {
			continue
		}
		name = strings.TrimSpace(line[:idx])
		version = strings.TrimSpace(line[idx+len(op):])
		if commaIdx := strings.Index(version, ","); commaIdx >= 0 {
			version = strings.TrimSpace(version[:commaIdx])
		}
		if name == "" || version == "" {
			return "", "", false
		}
		if strings.ContainsAny(version, "*") {
			return name, version, false // "==1.4.*" is a range in pin's clothing
		}
		return name, version, op == "==" || op == "==="
	}
	// A bare name with no version at all.
	if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.ContainsAny(trimmed, "=<>!~ ") {
		return trimmed, "", false
	}
	return "", "", false
}
