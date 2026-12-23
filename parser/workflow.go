package parser

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	expressionPattern = regexp.MustCompile(`(?s)\$\{\{(.*?)\}\}`)
	// secretUsePattern matches secrets.NAME and secrets['NAME'] anywhere in an
	// expression, and the bare word where all of them are passed on.
	secretUsePattern = regexp.MustCompile(`(?i)\bsecrets\b(?:\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)|\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])?`)
)

// maxSecretRefs is more than any real workflow has. Every step gets the secrets
// of its job and workflow, so a small file could otherwise ask for millions.
const maxSecretRefs = 50_000

// AllSecrets is the name recorded where a step gets every secret at once, as
// with toJSON(secrets) or secrets: inherit.
const AllSecrets = "*"

// jobStep names the entry for what a job itself uses: its container, its
// services, the reusable workflow it calls.
const jobStep = "(job)"

const reasonExpression = "chosen by an expression when the workflow runs, so there is no fixed reference to record"

// WorkflowParser parses GitHub Actions workflow YAML files.
type WorkflowParser struct{}

// NewWorkflowParser creates a new GitHub Actions workflow parser.
func NewWorkflowParser() *WorkflowParser {
	return &WorkflowParser{}
}

// Supports reports whether this parser handles the given file path.
func (p *WorkflowParser) Supports(path string) bool {
	return strings.Contains(path, ".github/workflows/") &&
		(strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml"))
}

// maxJobName is generous: GitHub allows 100 characters.
const maxJobName = 1000

// Parse extracts tool and secret references from a GitHub Actions workflow file.
func (p *WorkflowParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	var wf ghWorkflow
	if err := decodeYAML(content, &wf); err != nil {
		return nil, fmt.Errorf("parse workflow %s: %w", path, err)
	}
	c := &actionsCollector{result: &WorkflowFile{Path: path, Type: "github_actions"}}

	jobs := wf.Jobs
	for jobs.Kind == yaml.AliasNode {
		jobs = *jobs.Alias
	}
	if jobs.Kind != 0 && jobs.Kind != yaml.MappingNode && jobs.Tag != "!!null" {
		return nil, fmt.Errorf("parse workflow %s: jobs is not a mapping", path)
	}
	// Pairs of key and value, in the order of the file: a map would number the
	// steps differently on every run.
	shared, handedOn := secretNames(wf.Env), 0
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		name := jobs.Content[i].Value
		if name == "<<" {
			return nil, fmt.Errorf("parse workflow %s: jobs merged from elsewhere are not read", path)
		}
		if len(name) > maxJobName { // it is part of the name of each unnamed step
			return nil, fmt.Errorf("parse workflow %s: a job name longer than %d characters", path, maxJobName)
		}
		var job ghJob
		if err := jobs.Content[i+1].Decode(&job); err != nil {
			return nil, fmt.Errorf("parse workflow %s: job %s: %w", path, name, err)
		}
		inherited := slices.Concat(shared, secretNames(job.Env))
		handedOn += len(inherited)
		if handedOn <= maxSecretRefs {
			c.job(name, job, unique(inherited))
		}
		if handedOn > maxSecretRefs || len(c.result.Secrets) > maxSecretRefs {
			return nil, fmt.Errorf("parse workflow %s: more than %d uses of secrets", path, maxSecretRefs)
		}
	}
	return c.result, nil
}

// ParseAction reads the manifest (action.yml) of an action kept in the
// repository itself. What its steps use runs like what a workflow uses.
func (p *WorkflowParser) ParseAction(path string, content []byte) (*WorkflowFile, error) {
	var action struct {
		Runs struct {
			Image string   `yaml:"image"`
			Steps []ghStep `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := decodeYAML(content, &action); err != nil {
		return nil, fmt.Errorf("parse action %s: %w", path, err)
	}
	c := &actionsCollector{result: &WorkflowFile{Path: path, Type: "github_actions"}}
	switch image := action.Runs.Image; {
	case strings.HasPrefix(image, "docker://"):
		c.jobLevel("action", func() { c.uses(image, jobStep, "action") })
	case image != "":
		c.result.Dockerfile = image
	}
	c.steps("action", action.Runs.Steps, nil)
	return c.result, nil
}

type actionsCollector struct {
	result *WorkflowFile
	order  int
}

func (c *actionsCollector) job(name string, job ghJob, inherited []string) {
	if job.Uses != "" || job.Container.Image != "" || len(job.Services) > 0 {
		c.jobLevel(name, func() {
			if job.Uses != "" {
				c.uses(job.Uses, jobStep, name)
			}
			c.image(job.Container.Image, name)
			for _, service := range slices.Sorted(maps.Keys(job.Services)) {
				c.image(job.Services[service].Image, name)
			}
		})
		names := secretNames(job.With, job.Secrets, job.Container.rest, job.Env)
		if job.Secrets == "inherit" {
			names = []string{AllSecrets}
		}
		for _, s := range job.Services {
			names = append(names, s.names()...)
		}
		c.secrets(names, jobStep, name)
	}
	c.steps(name, job.Steps, inherited)
}

// jobLevel adds the entry for what a job itself uses.
func (c *actionsCollector) jobLevel(job string, add func()) {
	c.result.Steps = append(c.result.Steps, StepDef{Name: jobStep, Job: job, Order: c.order})
	c.order++
	add()
}

func (c *actionsCollector) steps(job string, steps []ghStep, inherited []string) {
	for _, step := range steps {
		name := step.Name
		if name == "" {
			name = step.ID
		}
		if name == "" {
			name = fmt.Sprintf("%s-step-%d", job, c.order)
		}
		c.result.Steps = append(c.result.Steps, StepDef{Name: name, Job: job, Order: c.order})
		c.order++
		if step.Uses != "" {
			c.uses(step.Uses, name, job)
		}
		// The environment of the job and the workflow reaches every step.
		c.secrets(append(secretNames(step.With, step.Env, step.Run), inherited...), name, job)
	}
}

// uses records what a "uses" value names.
func (c *actionsCollector) uses(uses, step, job string) {
	switch {
	case strings.Contains(uses, "${{"):
		c.result.unsupported("github_action", uses, reasonExpression)
	case strings.HasPrefix(uses, "./"), strings.HasPrefix(uses, "../"):
		c.result.Local = append(c.result.Local, uses)
	case strings.HasPrefix(uses, "docker://"):
		c.addImage(strings.TrimPrefix(uses, "docker://"), step, job)
	default:
		ref := parseActionRef(uses)
		if ref == nil {
			c.result.unsupported("github_action", uses, "no owner/repository@version could be read from it")
			return
		}
		ref.StepName, ref.JobName = step, job
		c.result.Tools = append(c.result.Tools, *ref)
	}
}

func (c *actionsCollector) image(image, job string) {
	if image != "" {
		c.addImage(image, jobStep, job)
	}
}

func (c *actionsCollector) addImage(image, step, job string) {
	if strings.Contains(image, "${{") {
		c.result.unsupported("docker", image, reasonExpression)
		return
	}
	ref, ok := parseImageRef(image)
	if !ok {
		c.result.unsupported("docker", image, "not an image reference")
		return
	}
	ref.StepName, ref.JobName = step, job
	c.result.Tools = append(c.result.Tools, ref)
}

func (c *actionsCollector) secrets(names []string, step, job string) {
	if len(c.result.Secrets) > maxSecretRefs {
		return // refused by Parse
	}
	for _, name := range unique(names) {
		c.result.Secrets = append(c.result.Secrets, SecretRef{Name: name, Source: "secrets", StepName: step, JobName: job})
	}
}

func unique(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// parseActionRef parses owner/repo[/path]@version, or returns nil. An action in
// a sub-path, or a reusable workflow, comes with its whole repository.
func parseActionRef(uses string) *ToolRef {
	slug, version, ok := strings.Cut(uses, "@")
	if !ok || version == "" {
		return nil
	}
	parts := strings.SplitN(slug, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return nil
	}
	return &ToolRef{
		Ecosystem: "github_action",
		Reference: parts[0] + "/" + parts[1] + "@" + version,
		Owner:     parts[0],
		Name:      parts[1],
		Version:   version,
	}
}

// secretNames lists the secrets the expressions in the values name.
func secretNames(values ...any) []string {
	var names []string
	for _, v := range values {
		eachString(v, func(s string) {
			for _, expr := range expressionPattern.FindAllStringSubmatch(s, -1) {
				for _, m := range secretUsePattern.FindAllStringSubmatch(expr[1], -1) {
					name := strings.ToUpper(m[1] + m[2]) // GitHub does not tell them apart
					if name == "" {
						name = AllSecrets
					}
					names = append(names, name)
				}
			}
		})
	}
	return names
}

// eachString visits every string in a decoded YAML value.
func eachString(v any, visit func(string)) {
	switch v := v.(type) {
	case string:
		visit(v)
	case []any:
		for _, e := range v {
			eachString(e, visit)
		}
	case map[string]any:
		for _, e := range v {
			eachString(e, visit)
		}
	}
}

// ghWorkflow is a minimal representation of a GitHub Actions workflow file.
type ghWorkflow struct {
	Env  any       `yaml:"env"`
	Jobs yaml.Node `yaml:"jobs"`
}

type ghJob struct {
	Uses      string             `yaml:"uses"`
	With      any                `yaml:"with"`
	Secrets   any                `yaml:"secrets"`
	Env       any                `yaml:"env"`
	Container ghImage            `yaml:"container"`
	Services  map[string]ghImage `yaml:"services"`
	Steps     []ghStep           `yaml:"steps"`
}

// ghImage is a container, written as its image or as a mapping with one.
type ghImage struct {
	Image string
	rest  any
}

func (i *ghImage) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&i.Image)
	}
	var m map[string]any
	if err := n.Decode(&m); err != nil {
		return err
	}
	i.Image, _ = m["image"].(string)
	i.rest = m
	return nil
}

func (i ghImage) names() []string { return secretNames(i.rest) }

type ghStep struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	Uses string `yaml:"uses"`
	With any    `yaml:"with"`
	Env  any    `yaml:"env"`
	Run  string `yaml:"run"`
}
