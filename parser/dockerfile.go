package parser

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// DockerfileParser finds the images a Dockerfile builds with: those of FROM, of
// COPY --from and RUN --mount from=, and the frontend named by "# syntax=".
type DockerfileParser struct{}

// NewDockerfileParser creates a new Dockerfile parser.
func NewDockerfileParser() *DockerfileParser {
	return &DockerfileParser{}
}

// Supports reports whether this parser handles the given file path.
func (p *DockerfileParser) Supports(path string) bool {
	base := strings.ToLower(path)
	return strings.HasSuffix(base, "dockerfile") ||
		strings.Contains(base, "dockerfile.")
}

const dockerJob = "docker-build"

var (
	syntaxPattern    = regexp.MustCompile(`(?i)^#\s*syntax\s*=\s*(\S+)`)
	copyFromPattern  = regexp.MustCompile(`(?i)\s--from=(\S+)`)
	mountPattern     = regexp.MustCompile(`(?i)\s--mount=(\S+)`)
	heredocPattern   = regexp.MustCompile(`<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	variablePattern  = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?-)([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))`)
	imageRefPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:-]*(@sha256:[a-fA-F0-9]+)?$`)
	directivePattern = regexp.MustCompile(`^#\s*[A-Za-z]+\s*=`)
)

// Parse extracts the image references of a Dockerfile.
func (p *DockerfileParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	d := &dockerfile{
		wf:     &WorkflowFile{Path: path, Type: "docker"},
		args:   map[string]string{},
		stages: map[string]bool{},
	}
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")

	// Directives stand before everything else.
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !directivePattern.MatchString(line) {
			break
		}
		if m := syntaxPattern.FindStringSubmatch(line); m != nil {
			d.image(m[1], "syntax")
		}
	}

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(lines[i])
			if next == "" || strings.HasPrefix(next, "#") {
				continue // comments and empty lines do not end an instruction
			}
			line = strings.TrimSuffix(line, "\\") + " " + next
		}
		instruction, rest, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
		switch strings.ToUpper(instruction) {
		case "ARG":
			d.arg(rest)
		case "FROM":
			d.from(rest)
		case "COPY", "ADD":
			if m := copyFromPattern.FindStringSubmatch(" " + rest); m != nil {
				d.source(m[1])
			}
			i = skipHeredocs(lines, i, rest)
		case "RUN":
			for _, m := range mountPattern.FindAllStringSubmatch(" "+rest, -1) {
				for option := range strings.SplitSeq(m[1], ",") {
					if from, ok := strings.CutPrefix(option, "from="); ok {
						d.source(from)
					}
				}
			}
			i = skipHeredocs(lines, i, rest)
		}
	}
	return d.wf, nil
}

// skipHeredocs returns the last line of the here-documents an instruction opens.
// Their text is a script, not instructions.
func skipHeredocs(lines []string, at int, rest string) int {
	for _, m := range heredocPattern.FindAllStringSubmatch(rest, -1) {
		for end := at + 1; end < len(lines); end++ {
			if strings.TrimSpace(lines[end]) == m[1] {
				at = end
				break
			}
		}
	}
	return at
}

type dockerfile struct {
	wf *WorkflowFile
	// args are the defaults of the arguments declared before the first FROM.
	args   map[string]string
	stages map[string]bool
	count  int
}

func (d *dockerfile) arg(rest string) {
	if d.count > 0 {
		return // of a stage; FROM does not see it
	}
	for _, field := range strings.Fields(rest) {
		if name, value, ok := strings.Cut(field, "="); ok {
			d.args[name] = strings.Trim(value, `"'`)
		}
	}
}

func (d *dockerfile) from(rest string) {
	fields := strings.Fields(rest)
	for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
		fields = fields[1:] // --platform
	}
	if len(fields) == 0 {
		d.unsupported("FROM", "names no image")
		return
	}
	stage := fmt.Sprintf("stage-%d", d.count)
	alias := ""
	if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
		alias = fields[2]
		stage = alias
	}
	image := strings.Trim(fields[0], `"'`)
	if !d.stages[strings.ToLower(image)] && image != "scratch" {
		d.image(image, stage)
	}
	d.count++
	if alias != "" {
		d.stages[strings.ToLower(alias)] = true
	}
}

// source records where COPY --from or a mount takes files from, unless that is
// a stage of this file.
func (d *dockerfile) source(from string) {
	from = strings.Trim(from, `"'`)
	if n, err := strconv.Atoi(from); (err == nil && n >= 0) || d.stages[strings.ToLower(from)] {
		return
	}
	d.image(from, fmt.Sprintf("copy-%d", len(d.wf.Steps)))
}

func (d *dockerfile) image(raw, step string) {
	image, ok := d.expand(raw)
	if !ok {
		d.unsupported(raw, "depends on a build argument without a default, so there is no fixed image to record")
		return
	}
	if d.stages[strings.ToLower(image)] || image == "scratch" {
		return
	}
	ref, ok := parseImageRef(image)
	if !ok {
		d.unsupported(raw, "not an image reference")
		return
	}
	ref.StepName, ref.JobName = step, dockerJob
	d.wf.Tools = append(d.wf.Tools, ref)
	d.wf.Steps = append(d.wf.Steps, StepDef{Name: step, Job: dockerJob, Order: len(d.wf.Steps)})
}

func (d *dockerfile) unsupported(raw, reason string) {
	d.wf.Unsupported = append(d.wf.Unsupported, UnsupportedRef{Ecosystem: "docker", Raw: raw, Reason: reason})
}

// expand puts in the defaults of the build arguments: what a build without
// --build-arg uses.
func (d *dockerfile) expand(s string) (string, bool) {
	known := true
	out := variablePattern.ReplaceAllStringFunc(s, func(v string) string {
		m := variablePattern.FindStringSubmatch(v)
		value, set := d.args[m[1]+m[4]]
		switch {
		case set && (value != "" || m[2] != ":-"):
			return value
		case m[2] != "":
			return m[3]
		}
		known = false
		return ""
	})
	return out, known && !strings.Contains(out, "$")
}

// parseImageRef splits image[:tag][@digest]. The reference stays as written.
func parseImageRef(image string) (ToolRef, bool) {
	if !imageRefPattern.MatchString(image) {
		return ToolRef{}, false
	}
	ref := ToolRef{Ecosystem: "docker", Reference: image, Name: image, Version: "latest"}
	if name, digest, ok := strings.Cut(image, "@"); ok {
		ref.Name, ref.Version = name, digest
	} else if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		ref.Name, ref.Version = image[:i], image[i+1:] // else a registry's port
	}
	if i := strings.LastIndex(ref.Name, "/"); i >= 0 {
		ref.Owner = ref.Name[:i]
	}
	return ref, ref.Name != "" && ref.Version != ""
}
