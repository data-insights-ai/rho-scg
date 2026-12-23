package parser

import (
	"encoding/csv"
	"fmt"
	"path/filepath"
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
	base := strings.ToLower(filepath.Base(path))
	for _, name := range []string{"dockerfile", "containerfile"} {
		if base == name || strings.HasPrefix(base, name+".") || strings.HasSuffix(base, "."+name) {
			return true
		}
	}
	return false
}

// IsDockerfile reports whether a file with such a name can be built. The name
// alone does not say: dockerfile.go may be source code about Dockerfiles, and
// Dockerfile.dockerignore is a list of files.
func IsDockerfile(content []byte) bool {
	instructions, _, err := dockerfileInstructions(content)
	if err != nil || dockerfileSyntax(content) != "" {
		return true // for Parse to judge
	}
	if len(instructions) == 0 {
		return false
	}
	first, _ := cutInstruction(instructions[0])
	return first == "FROM" || first == "ARG"
}

const dockerJob = "docker-build"

var imageRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:-]*(@sha256:[a-fA-F0-9]+)?$`)

// Parse extracts the image references of a Dockerfile.
func (p *DockerfileParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	instructions, escape, err := dockerfileInstructions(content)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	d := &dockerfile{
		wf:     &WorkflowFile{Path: path, Type: "docker"},
		escape: escape,
		args:   map[string]string{},
		stages: map[string]bool{},
	}
	if syntax := dockerfileSyntax(content); syntax != "" {
		d.image(syntax, syntax, "syntax")
	}
	for _, line := range instructions {
		d.instruction(line)
	}
	return d.wf, nil
}

type dockerfile struct {
	wf     *WorkflowFile
	escape rune
	// args are the defaults of the arguments declared before the first FROM.
	args   map[string]string
	stages map[string]bool
	count  int
}

func (d *dockerfile) instruction(line string) {
	name, args := cutInstruction(line)
	flags, rest := dockerFlags(args, d.escape)
	switch name {
	case "ONBUILD": // runs in the build that starts from this image
		d.instruction(args)
	case "ARG":
		d.arg(rest)
	case "FROM":
		d.from(rest)
	case "COPY":
		for _, flag := range flags {
			from, ok := strings.CutPrefix(flag, "--from=")
			if n, err := strconv.Atoi(from); ok && (err != nil || n < 0 || n >= d.count) {
				d.source(from)
			}
		}
	case "ADD":
		for _, word := range dockerWords(rest, d.escape) {
			if strings.Contains(word, "://") || strings.Contains(word, "git@") {
				d.wf.unsupported("docker", word, "downloaded during the build; there is no recorded digest to compare with")
			}
		}
	case "RUN":
		for _, flag := range flags {
			if mount, ok := strings.CutPrefix(flag, "--mount="); ok {
				d.mount(mount)
			}
		}
	}
}

// mount reads the comma-separated options of RUN --mount.
func (d *dockerfile) mount(options string) {
	fields, err := csv.NewReader(strings.NewReader(options)).Read()
	if err != nil {
		d.wf.unsupported("docker", "--mount="+options, "the options of this mount could not be read")
		return
	}
	for _, field := range fields {
		if key, from, _ := strings.Cut(field, "="); strings.EqualFold(key, "from") {
			d.source(from)
		}
	}
}

func (d *dockerfile) arg(rest string) {
	if d.count > 0 {
		return // of a stage; FROM does not see it
	}
	for _, word := range dockerWords(rest, d.escape) {
		name, value, ok := strings.Cut(word, "=")
		if !ok {
			continue
		}
		if value, ok = d.expand(value); ok {
			d.args[name] = value
		} else {
			delete(d.args, name)
		}
	}
}

func (d *dockerfile) from(rest string) {
	fields := dockerfileSpace.Split(strings.TrimSpace(rest), -1)
	stage, alias := fmt.Sprintf("stage-%d", d.count), ""
	d.count++
	if len(fields) == 3 && strings.EqualFold(fields[1], "AS") {
		alias = strings.ToLower(fields[2])
		stage = fields[2]
	} else if len(fields) != 1 || fields[0] == "" {
		d.wf.unsupported("docker", "FROM "+rest, "no image could be read from it")
		return
	}
	image, ok := d.expand(fields[0])
	switch {
	case !ok:
		d.wf.unsupported("docker", fields[0], "depends on a build argument without a default, so there is no fixed image to record")
	case !d.stages[strings.ToLower(image)] && image != "scratch":
		d.image(image, fields[0], stage)
	}
	if alias != "" {
		d.stages[alias] = true
	}
}

// source records where COPY --from or a mount takes files from, unless that is
// a stage of this file.
func (d *dockerfile) source(from string) {
	if from == "" || from == "scratch" || d.stages[strings.ToLower(from)] {
		return
	}
	d.image(from, from, fmt.Sprintf("copy-%d", len(d.wf.Steps)))
}

func (d *dockerfile) image(image, written, step string) {
	ref, ok := parseImageRef(image)
	if !ok {
		d.wf.unsupported("docker", written, "not an image reference")
		return
	}
	ref.StepName, ref.JobName = step, dockerJob
	d.wf.Tools = append(d.wf.Tools, ref)
	d.wf.Steps = append(d.wf.Steps, StepDef{Name: step, Job: dockerJob, Order: len(d.wf.Steps)})
}

// expand resolves quotes and escapes and puts in the defaults of the build
// arguments: what a build without --build-arg uses.
func (d *dockerfile) expand(s string) (string, bool) {
	lex := dockerLex{in: s, escape: d.escape, args: d.args}
	out, _, err := lex.process(lexEnd, false, false)
	return out, err == nil && !lex.unknown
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
