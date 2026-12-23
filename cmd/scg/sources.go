package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/data-insights-ai/rho-scg/parser"
)

// lockfileNames are the project files read under exactly this name.
var lockfileNames = []string{
	"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
	"poetry.lock", "uv.lock", "Pipfile.lock", "requirements.txt",
}

// unreadLockfiles are lock files of ecosystems or tools scg has no parser for.
// They are named as not covered: a project with only a yarn.lock must not look
// as if its packages were checked.
var unreadLockfiles = []string{
	"yarn.lock", "bun.lock", "bun.lockb", "pdm.lock", "go.sum", "Cargo.lock",
	"Gemfile.lock", "composer.lock", "gradle.lockfile", "packages.lock.json",
}

// readProject parses every supported file of a project: the workflows, the
// local actions they use, the lock files and Dockerfiles in its root. init
// records and check compares what this returns.
func readProject(root, workflowDir string) ([]*parser.WorkflowFile, error) {
	paths, err := discoverWorkflows(workflowDir)
	if err != nil {
		return nil, err
	}
	workflows, err := parseWorkflows(parser.NewWorkflowParser(), paths)
	if err != nil {
		return nil, err
	}
	if workflows, err = readLocalActions(root, workflows); err != nil {
		return nil, err
	}
	extra, err := parseWithMultiParser([]parser.Parser{
		parser.NewNPMPackageParser(),
		parser.NewPNPMLockParser(),
		parser.NewPythonLockParser(),
		parser.NewPyPIRequirementsParser(),
		parser.NewDockerfileParser(),
	}, discoverLockfiles(root))
	if err != nil {
		return nil, err
	}
	workflows = append(workflows, extra...)
	for _, name := range unreadLockfiles {
		if path := filepath.Join(root, name); isRegularFile(path) {
			workflows = append(workflows, &parser.WorkflowFile{Path: path, Type: "unsupported", Unsupported: []parser.UnsupportedRef{{
				Raw: name, Reason: "a lock file scg does not read",
			}}})
		}
	}
	return workflows, nil
}

// readLocalActions adds the actions of the repository itself that the workflows,
// or other such actions, use.
func readLocalActions(root string, files []*parser.WorkflowFile) ([]*parser.WorkflowFile, error) {
	p := parser.NewWorkflowParser()
	seen := map[string]bool{}
	for i := 0; i < len(files); i++ { // files grows
		wf := files[i]
		for _, use := range wf.Local {
			rel := filepath.Clean(use)
			if seen[rel] {
				continue
			}
			seen[rel] = true
			if ext := filepath.Ext(rel); (ext == ".yml" || ext == ".yaml") && filepath.Dir(rel) == filepath.Join(".github", "workflows") {
				continue // a reusable workflow, read with the others
			}
			path := localActionFile(root, rel)
			if path == "" {
				wf.Unsupported = append(wf.Unsupported, parser.UnsupportedRef{
					Ecosystem: "github_action", Raw: use, Reason: "a local action whose action.yml is not in the repository",
				})
				continue
			}
			content, err := readSourceFile(path)
			if err != nil {
				return nil, err
			}
			action, err := p.ParseAction(path, content)
			if err != nil {
				return nil, err
			}
			files = append(files, action)
		}
	}
	return files, nil
}

func localActionFile(root, rel string) string {
	if !filepath.IsLocal(rel) {
		return ""
	}
	for _, name := range []string{"action.yml", "action.yaml"} {
		if path := filepath.Join(root, rel, name); isRegularFile(path) {
			return path
		}
	}
	return ""
}

// resolveProjectRoot decides which directory holds the project. An explicit
// root wins. Otherwise the conventional .github/workflows layout names its
// own repository root, and anything else falls back to the working
// directory, which is where a local run starts.
func resolveProjectRoot(projectRoot, workflowDir string) string {
	if projectRoot != "" {
		return projectRoot
	}
	clean := filepath.Clean(workflowDir)
	if filepath.Base(clean) == "workflows" && filepath.Base(filepath.Dir(clean)) == ".github" {
		return filepath.Dir(filepath.Dir(clean))
	}
	return "."
}

// discoverWorkflows lists the workflow files under dir. A directory that is
// not there, and a directory without workflow files, are both "no
// workflows": CI configuration is optional input. A path that exists but is
// not a directory is a misconfiguration and is still reported, as are
// permission and I/O errors.
func discoverWorkflows(dir string) ([]string, error) {
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("workflow directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workflow directory %q is not a directory", dir)
	}

	var paths []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read workflow directory: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		full := filepath.Join(dir, name)
		// Skip anything that is not a regular file here, so a named pipe or
		// device node never reaches os.Open at all.
		if !isRegularFile(full) {
			continue
		}
		paths = append(paths, full)
	}

	if len(paths) == 0 {
		return nil, nil
	}

	sort.Strings(paths)
	return paths, nil
}

// parseWorkflows parses all workflow files.
func parseWorkflows(p parser.Parser, paths []string) ([]*parser.WorkflowFile, error) {
	var workflows []*parser.WorkflowFile
	for _, path := range paths {
		content, err := readSourceFile(path)
		if err != nil {
			return nil, err
		}
		wf, err := p.Parse(path, content)
		if err != nil {
			return nil, err
		}
		workflows = append(workflows, wf)
	}
	return workflows, nil
}

// readsFile reports whether a file of this name in the project root is parsed.
func readsFile(name string) bool {
	lower := strings.ToLower(name)
	return slices.Contains(lockfileNames, name) ||
		strings.HasPrefix(name, "requirements-") && strings.HasSuffix(name, ".txt") ||
		lower == "dockerfile" || strings.HasSuffix(lower, ".dockerfile") || strings.HasPrefix(lower, "dockerfile.")
}

// discoverLockfiles finds ecosystem lockfiles in the repo root directory.
// Returns a sorted list of paths. Empty slice if none found (not an error).
func discoverLockfiles(repoRoot string) []string {
	info, err := os.Stat(repoRoot)
	if err != nil || !info.IsDir() {
		return nil
	}

	entries, err := os.ReadDir(repoRoot)
	if err != nil {
		return nil
	}

	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !readsFile(name) {
			continue
		}
		// e.IsDir() is false for a named pipe or device node, so the type has
		// to be checked explicitly: reading either one hangs or exhausts
		// memory, and a contributor chooses what lands in the repository root.
		full := filepath.Join(repoRoot, name)
		if !isRegularFile(full) {
			continue
		}
		paths = append(paths, full)
	}

	sort.Strings(paths)
	return paths
}

// parseWithMultiParser routes each file to the first parser that supports it.
func parseWithMultiParser(parsers []parser.Parser, paths []string) ([]*parser.WorkflowFile, error) {
	var results []*parser.WorkflowFile
	for _, path := range paths {
		content, err := readSourceFile(path)
		if err != nil {
			return nil, err
		}

		var matched parser.Parser
		for _, p := range parsers {
			if p.Supports(path) {
				matched = p
				break
			}
		}
		if matched == nil {
			continue // no parser supports this file
		}

		wf, err := matched.Parse(path, content)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		results = append(results, wf)
	}
	return results, nil
}
