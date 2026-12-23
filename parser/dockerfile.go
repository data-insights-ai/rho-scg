package parser

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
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
	return first == "FROM" || first == "ARG" || strings.HasPrefix(first, "{")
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
		stages: map[string]*dockerStage{},
	}
	d.stage = &dockerStage{}
	if syntax := dockerfileSyntax(content); syntax != "" {
		d.image(syntax, syntax, "syntax")
	}
	for _, line := range instructions {
		d.instruction(line)
	}
	if d.count > maxDockerStages {
		return nil, fmt.Errorf("parse %s: more than %d stages", path, maxDockerStages)
	}
	return d.wf, nil
}

const maxDockerStages = 1000

type dockerfile struct {
	wf     *WorkflowFile
	escape rune
	// args are the defaults of the arguments declared before the first FROM.
	args   map[string]string
	stages map[string]*dockerStage
	stage  *dockerStage // the current one
	count  int
}

// dockerStage holds the variables of a stage. An ARG is not passed on to the
// stages built on it, an ENV is, and it wins over an ARG.
type dockerStage struct {
	base      *dockerStage
	args, env map[string]string
}

func (s *dockerStage) lookup(name string) (string, bool) {
	for at := s; at != nil; at = at.base {
		if value, ok := at.env[name]; ok {
			return value, true
		}
	}
	value, ok := s.args[name]
	return value, ok
}

func (d *dockerfile) instruction(line string) {
	if d.count > maxDockerStages {
		return // refused by Parse
	}
	name, args := cutInstruction(line)
	flags, rest := dockerFlags(args, d.escape)
	switch name {
	case "ONBUILD": // runs in the build that starts from this image
		d.instruction(args)
	case "ARG":
		d.arg(rest)
	case "ENV":
		d.env(rest)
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
		d.add(rest)
	case "RUN":
		for _, flag := range flags {
			if mount, ok := strings.CutPrefix(flag, "--mount="); ok {
				d.mount(mount)
			}
		}
	}
}

// add names the sources that are not files of the project.
func (d *dockerfile) add(rest string) {
	var words []string
	if json.Unmarshal([]byte(rest), &words) != nil {
		words = dockerWords(rest, d.escape)
	}
	for _, word := range words {
		source, known := d.expand(word, d.stage.lookup)
		switch {
		case remoteSourcePattern.MatchString(source):
			d.wf.unsupported("docker", source, "downloaded during the build; there is no recorded digest to compare with")
		case !known:
			d.wf.unsupported("docker", word, "depends on a variable without a value here, which may be an address")
		}
	}
}

// remoteSourcePattern finds addresses and git repositories, also as git's
// "host:path" and docker's "github.com/…".
var remoteSourcePattern = regexp.MustCompile(`://|^github\.com/|^[^/]*@[^/]*:|^[\w.-]+\.[\w.-]+:`)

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
	args, lookup := d.args, d.global
	if d.count > 0 {
		args, lookup = d.stage.args, d.stage.lookup
	}
	for _, word := range dockerWords(rest, d.escape) {
		name, value, ok := strings.Cut(word, "=")
		if ok {
			value, ok = d.expand(value, lookup)
		} else {
			value, ok = d.args[name] // the one declared before the first FROM
		}
		if ok {
			args[name] = value
		} else {
			delete(args, name)
		}
	}
}

// env reads "name=value …" or the old "name value".
func (d *dockerfile) env(rest string) {
	words := dockerWords(rest, d.escape)
	if len(words) > 0 && !strings.Contains(words[0], "=") {
		words = []string{words[0] + "=" + strings.TrimSpace(strings.TrimPrefix(rest, words[0]))}
	}
	set := map[string]string{} // seen by the next instruction only
	for _, word := range words {
		name, value, _ := strings.Cut(word, "=")
		value, known := d.expand(value, d.stage.lookup)
		if !known {
			value = "${" + name + "}://" // may be an address
		}
		set[name] = value
	}
	maps.Copy(d.stage.env, set)
}

func (d *dockerfile) global(name string) (string, bool) {
	value, ok := d.args[name]
	return value, ok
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
	image, ok := d.expand(fields[0], d.global)
	base := d.stages[strings.ToLower(image)]
	d.stage = &dockerStage{base: base, args: map[string]string{}, env: map[string]string{}}
	switch {
	case !ok:
		d.wf.unsupported("docker", fields[0], "depends on a build argument without a default, so there is no fixed image to record")
	case base == nil && image != "scratch":
		d.image(image, fields[0], stage)
	}
	if alias != "" {
		d.stages[alias] = d.stage
	}
}

// source records where COPY --from or a mount takes files from, unless that is
// a stage of this file.
func (d *dockerfile) source(from string) {
	if from == "" || from == "scratch" || d.stages[strings.ToLower(from)] != nil {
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

// expand resolves quotes and escapes and puts in the values of variables: what a
// build without --build-arg uses.
func (d *dockerfile) expand(s string, lookup func(string) (string, bool)) (string, bool) {
	lex := dockerLex{in: s, escape: d.escape, lookup: lookup}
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
