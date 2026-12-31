package parser

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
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
	return strings.Contains(base, "requirements") && strings.HasSuffix(base, ".txt")
}

var (
	pipLineEnds       = regexp.MustCompile(`\r\n|[\r\v\f\x{1c}\x{1d}\x{1e}\x{85}\x{2028}\x{2029}]`)
	pipCommentPattern = regexp.MustCompile(`(^|\s+)#.*$`)
	pipCodingPattern  = regexp.MustCompile(`coding[:=]\s*([-\w.]+)`)
	pipNamePattern    = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	pipPinPattern     = regexp.MustCompile(`^\(?\s*={2,3}\s*([A-Za-z0-9.!+_-]+)\s*\)?$`)
	pipRangePattern   = regexp.MustCompile(`^(?:$|\(?\s*[=<>!~])`)
)

// Parse extracts Python package references from a requirements.txt file.
func (p *PyPIRequirementsParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	wf := &WorkflowFile{Path: path, Type: "pypi"}
	lines, err := pipLines(content)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var tools []ToolRef
	for _, line := range lines {
		requirement, options := splitPipOptions(line)
		if requirement == "" {
			if !p.harmless(options) {
				wf.unsupported("pypi", line, "an option that may bring in packages or another index, which are not checked")
			}
			continue
		}
		spec, _, _ := strings.Cut(requirement, ";") // the environment it applies to
		m := pipNamePattern.FindStringSubmatch(strings.TrimSpace(spec))
		switch {
		case m == nil || !pipRangePattern.MatchString(m[2]):
			wf.unsupported("pypi", requirement, "no package and version could be read from this requirement")
		case !pipPinPattern.MatchString(m[2]):
			// ">=1.0" and "~=1.0" do not name the artifact pip will install;
			// recording 1.0 would compare a version nobody asked for.
			wf.unsupported("pypi", strings.TrimSpace(spec), "version range: pin with == for a baseline entry, or record a resolved requirements file")
		default:
			name, version := normalizePyPIName(m[1]), pipPinPattern.FindStringSubmatch(m[2])[1]
			var hashes []any
			for i, o := range options {
				if value, ok := strings.CutPrefix(o, "--hash="); ok {
					hashes = append(hashes, value)
				} else if o == "--hash" && i+1 < len(options) {
					hashes = append(hashes, options[i+1])
				}
			}
			tools = append(tools, ToolRef{Ecosystem: "pypi", Reference: name + "@" + version, Name: name, Version: version, SHA256: pipHashes(hashes)})
		}
	}

	if len(tools) == 0 {
		return wf, nil
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Reference < tools[j].Reference
	})

	for i := range tools {
		tools[i].StepName, tools[i].JobName = pythonStep, pythonJob
	}

	wf.Tools = tools
	wf.Steps = []StepDef{{
		Name:  pythonStep,
		Job:   pythonJob,
		Order: 0,
	}}

	return wf, nil
}

// pipLines returns the logical lines of a requirements file as pip reads them:
// Python's line ends, a backslash that continues any line but a comment, and
// comments removed.
func pipLines(content []byte) ([]string, error) {
	content = bytes.TrimPrefix(content, utf8BOM)
	if bytes.HasPrefix(content, []byte{0xff, 0xfe}) || bytes.HasPrefix(content, []byte{0xfe, 0xff}) || bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content) {
		return nil, errors.New("not UTF-8")
	}
	for _, line := range bytes.SplitN(content, []byte("\n"), 3)[:min(2, bytes.Count(content, []byte("\n"))+1)] {
		for _, m := range pipCodingPattern.FindAllSubmatch(line, -1) {
			if name := strings.ToLower(string(m[1])); line[0] == '#' && name != "utf-8" && name != "utf8" && name != "ascii" {
				return nil, fmt.Errorf("the text encoding %s is not read", name)
			}
		}
	}
	text := pipLineEnds.ReplaceAllString(string(content), "\n")
	raw := strings.Split(text, "\n")
	var lines []string
	var whole strings.Builder
	end := func() {
		if line := strings.TrimSpace(pipCommentPattern.ReplaceAllString(whole.String(), "")); line != "" {
			lines = append(lines, line)
		}
		whole.Reset()
	}
	for _, line := range raw {
		comment := strings.HasPrefix(strings.TrimSpace(line), "#")
		if !comment && strings.HasSuffix(line, "\\") {
			whole.WriteString(strings.Trim(line, "\\"))
			continue
		}
		if comment {
			whole.WriteByte(' ') // so that it stays one after the joining
		}
		whole.WriteString(line)
		end()
	}
	end()
	return lines, nil
}

// splitPipOptions separates a requirement from the options after it, which
// begin at the first word with a dash.
func splitPipOptions(line string) (requirement string, options []string) {
	words := strings.Fields(line)
	at := slices.IndexFunc(words, func(w string) bool { return strings.HasPrefix(w, "-") })
	if at < 0 {
		at = len(words)
	}
	return strings.Join(words[:at], " "), words[at:]
}

// harmless reports whether every option of a line is known to bring in nothing
// that is not checked. pip accepts abbreviations, so an unknown one is not.
func (p *PyPIRequirementsParser) harmless(options []string) bool {
	for i := 0; i < len(options); i++ {
		name, value, joined := strings.Cut(options[i], "=")
		switch name {
		case "--pre", "--prefer-binary", "--require-hashes":
			if joined {
				return false
			}
			continue
		case "-r", "--requirement", "-i", "--index-url", "--extra-index-url", "--no-binary", "--only-binary", "--use-feature":
		default:
			return false
		}
		if !joined {
			if i++; i == len(options) {
				return false
			}
			value = options[i]
		}
		switch name {
		case "-r", "--requirement":
			if filepath.Base(value) != value || !p.Supports(value) {
				return false // else it lies beside this one, and is read itself
			}
		case "-i", "--index-url", "--extra-index-url":
			if !IsPyPI(value) {
				return false
			}
		}
	}
	return true
}
