package parser

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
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
	return dockerfileNamePattern.MatchString(filepath.Base(path))
}

var dockerfileNamePattern = regexp.MustCompile(`(?i)^(?:.*[._-])?(?:docker|container)file(?:[._-].*)?$`)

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
	d.stage = newDockerStage(nil)
	if syntax := dockerfileSyntax(content); syntax != "" {
		d.image(syntax, syntax, "syntax")
	}
	for _, line := range instructions {
		d.instruction(line)
	}
	d.endStage()
	if d.count > maxDockerStages {
		return nil, fmt.Errorf("parse %s: more than %d stages", path, maxDockerStages)
	}
	if d.expanded > maxExpanded {
		return nil, fmt.Errorf("parse %s: its variables expand to more than %d bytes", path, maxExpanded)
	}
	return d.wf, nil
}

// What reading a Dockerfile may cost: a variable is looked up in every stage
// below, and a long value can be used on every line.
const (
	maxDockerStages = 200
	maxExpanded     = 2 << 20
)

type dockerfile struct {
	wf     *WorkflowFile
	escape rune
	// args are the defaults of the arguments declared before the first FROM.
	args   map[string]string
	stages map[string]*dockerStage
	stage  *dockerStage // the current one
	count  int
	// expanded counts the bytes read and put in for variables, also those that a
	// modifier then left out.
	expanded int
}

// dockerStage holds the variables of a stage: the last ARG or ENV wins, and a
// stage built on this one starts with them.
type dockerStage struct {
	base      *dockerStage
	variables map[string]string
	// triggers are the ONBUILD instructions. They run after this stage, in the
	// one built on it; onbuild holds the variables then.
	triggers []string
	onbuild  *dockerStage
}

func newDockerStage(base *dockerStage) *dockerStage {
	if base != nil && base.onbuild != nil {
		base = base.onbuild
	}
	return &dockerStage{base: base, variables: map[string]string{}}
}

func (s *dockerStage) lookup(name string) (string, bool) {
	for ; s != nil; s = s.base {
		if value, ok := s.variables[name]; ok {
			return value, true
		}
	}
	return "", false
}

func (d *dockerfile) instruction(line string) {
	if d.count > maxDockerStages || d.expanded > maxExpanded {
		return // refused by Parse
	}
	name, args := cutInstruction(line)
	flags, rest := dockerFlags(args, d.escape)
	switch name {
	case "ONBUILD":
		d.stage.triggers = append(d.stage.triggers, args)
	case "ARG":
		d.arg(rest)
	case "ENV":
		d.env(rest, slices.Contains(flags, "--unset"))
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
		source, known := d.expand(word, true)
		switch {
		case remoteSourcePattern.MatchString(source):
			d.wf.unsupported("docker", source, "downloaded during the build; there is no recorded digest to compare with")
		case !known:
			if source != "" { // what is known of it, which may hold a password
				word += mark("value", source)
			}
			d.wf.unsupported("docker", word, "depends on a variable without a value here, which may be an address")
		}
	}
}

// remoteSourcePattern finds addresses and git repositories, also as git's
// "host:path" and docker's "github.com/…".
var remoteSourcePattern = regexp.MustCompile(`://|^github\.com/|^[^/]*@[^/]*:|^[\w.-]+\.[\w.-]+:`)

// endStage runs the triggers of the current stage. The builder kept them as text
// and reads them without the directives of this file.
func (d *dockerfile) endStage() {
	stage, escape := d.stage, d.escape
	if len(stage.triggers) == 0 {
		return
	}
	stage.onbuild = newDockerStage(stage)
	d.stage, d.escape = stage.onbuild, '\\'
	for _, trigger := range stage.triggers {
		if name, _ := cutInstruction(trigger); name == "ONBUILD" || name == "FROM" {
			d.wf.unsupported("docker", "ONBUILD "+trigger, "the builder refuses this trigger")
			continue
		}
		d.instruction(trigger)
	}
	d.stage, d.escape = stage, escape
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
	for _, word := range dockerWords(rest, d.escape) {
		name, written, ok := strings.Cut(word, "=")
		var value string
		if ok {
			value = d.value(written, d.count > 0)
		} else if value, ok = d.args[name]; !ok { // declared before the first FROM
			continue
		}
		if d.count > 0 {
			d.stage.variables[name] = value
		} else {
			d.args[name] = value
		}
	}
}

// env reads "name=value …" or the old "name value".
func (d *dockerfile) env(rest string, unset bool) {
	words := dockerWords(rest, d.escape)
	if len(words) > 0 && !unset && !strings.Contains(words[0], "=") {
		words = []string{words[0] + "=" + strings.TrimSpace(strings.TrimPrefix(rest, words[0]))}
	}
	set := map[string]string{} // seen by the next instruction only
	for _, word := range words {
		name, written, _ := strings.Cut(word, "=")
		if set[name] = unknownValue; !unset {
			set[name] = d.value(written, true)
		}
	}
	maps.Copy(d.stage.variables, set)
}

// value expands what is assigned to a variable.
func (d *dockerfile) value(written string, inStage bool) string {
	value, known := d.expand(written, inStage)
	if !known {
		return unknownValue + value
	}
	return value
}

func (d *dockerfile) global(name string) (string, bool) {
	value, ok := d.args[name]
	return value, ok
}

func (d *dockerfile) from(rest string) {
	fields := dockerfileSpace.Split(strings.TrimSpace(rest), -1)
	stage, alias := fmt.Sprintf("stage-%d", d.count), ""
	d.endStage()
	d.count++
	d.stage = newDockerStage(nil)
	if len(fields) == 3 && strings.EqualFold(fields[1], "AS") {
		alias = strings.ToLower(fields[2])
		stage = fields[2]
	} else if len(fields) != 1 || fields[0] == "" {
		d.wf.unsupported("docker", "FROM "+rest, "no image could be read from it")
		return
	}
	image, ok := d.expand(fields[0], false)
	base := d.stages[strings.ToLower(image)]
	d.stage = newDockerStage(base)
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
// build without --build-arg uses. FROM sees only the arguments before the first
// one. If not all is known, the result is the rest.
func (d *dockerfile) expand(s string, inStage bool) (string, bool) {
	if d.expanded > maxExpanded {
		return "", false // refused by Parse
	}
	lex := dockerLex{in: s, escape: d.escape, lookup: d.global}
	if inStage {
		lex.lookup, lex.open = d.stage.lookup, true
	}
	out, _, err := lex.process(lexEnd, false, false)
	d.expanded += len(s) + min(lex.put, maxDockerValue)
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
