package parser

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// ActionsLockParser reads .github/workflows/actions.lock, in which GitHub's own
// "gh actions-lock" records the commit of every action the workflows use, also
// of those that other actions use.
type ActionsLockParser struct{}

// NewActionsLockParser creates a parser for GitHub's workflow lock file.
func NewActionsLockParser() *ActionsLockParser { return &ActionsLockParser{} }

// Supports reports whether this parser handles the given file path.
func (p *ActionsLockParser) Supports(file string) bool { return path.Base(file) == "actions.lock" }

var lockedCommitPattern = regexp.MustCompile(`^(?:sha1-)?([0-9a-f]{40})$`)

// Parse extracts the locked actions, each with its Commit.
func (p *ActionsLockParser) Parse(file string, content []byte) (*WorkflowFile, error) {
	var lock struct {
		Version      string `yaml:"version"`
		Dependencies map[string]struct {
			Hostname string `yaml:"hostname"`
			Ref      string `yaml:"ref"`
			Commit   string `yaml:"commit"`
		} `yaml:"dependencies"`
	}
	if err := decodeYAML(content, &lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	if lock.Version == "" {
		return nil, fmt.Errorf("parse %s: it names no version of its format", file)
	}
	wf := &WorkflowFile{Path: file, Type: "github_actions_lock"}
	for _, key := range slices.Sorted(maps.Keys(lock.Dependencies)) {
		locked := lock.Dependencies[key]
		if locked.Hostname != "" && !strings.EqualFold(locked.Hostname, "github.com") {
			wf.unsupported("github_action", key, "an action from "+locked.Hostname+", which is not read")
			continue
		}
		// The first format wrote the commit behind the reference as well.
		name, version, _ := strings.Cut(key, "@")
		version, _, _ = strings.Cut(version, ":")
		if locked.Ref != "" {
			version = locked.Ref
		}
		commit := lockedCommitPattern.FindStringSubmatch(locked.Commit)
		ref := parseActionRef(name + "@" + version)
		if ref == nil || commit == nil {
			wf.unsupported("github_action", key, "no action and commit could be read from it")
			continue
		}
		ref.Commit = commit[1]
		wf.Tools = append(wf.Tools, *ref)
	}
	return wf, nil
}
