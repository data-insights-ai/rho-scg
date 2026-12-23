// Package project reads the files in which a project declares its dependencies.
package project

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/parser"
)

// projectParsers read the files in the root of a project.
var projectParsers = []parser.Parser{
	parser.NewNPMPackageParser(),
	parser.NewPNPMLockParser(),
	parser.NewPythonLockParser(),
	parser.NewPyPIRequirementsParser(),
	parser.NewDockerfileParser(),
}

func parserFor(name string) parser.Parser {
	for _, p := range projectParsers {
		if p.Supports(name) {
			return p
		}
	}
	return nil
}

// unreadFiles declare dependencies scg has no parser for. They are named as not
// covered: a project with only a yarn.lock must not look as if its packages were
// checked.
var unreadFiles = []string{
	"yarn.lock", "bun.lock", "bun.lockb", "pdm.lock", "pylock.toml", "go.sum", "Cargo.lock",
	"Gemfile.lock", "composer.lock", "gradle.lockfile", "packages.lock.json",
}

var composePattern = regexp.MustCompile(`(?i)^(?:docker-|podman-)?compose(?:[._-].*)?\.ya?ml$`)

// declaresUnread reports whether a file declares dependencies scg does not read.
func declaresUnread(path string) bool {
	name := filepath.Base(path)
	return slices.Contains(unreadFiles, name) || composePattern.MatchString(name) ||
		filepath.Base(filepath.Dir(path)) == "requirements" && filepath.Ext(name) == ".txt"
}

// ownDirectories hold the version control's, installed or generated files, not
// the project's.
var ownDirectories = []string{
	".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", ".tox", ".nox", ".direnv",
	"__pycache__", ".cache", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".pnpm-store", ".terraform",
}

// isWorktree reports whether a directory is a linked worktree: its ".git" names
// a directory of git's whose "gitdir" file names that ".git" again. A submodule,
// whatever its name, has no such file.
func isWorktree(dir string) bool {
	link := filepath.Join(dir, ".git")
	content, err := os.ReadFile(link) // #nosec G304 -- a directory of the project
	if err != nil {
		return false
	}
	target, ok := strings.CutPrefix(strings.TrimSpace(string(content)), "gitdir: ")
	if !ok {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(dir, target)
	}
	if filepath.Base(filepath.Dir(target)) != "worktrees" {
		return false
	}
	back, err := os.ReadFile(filepath.Join(target, "gitdir")) // #nosec G304 -- git's own directory
	if err != nil {
		return false
	}
	backLink := strings.TrimSpace(string(back))
	if !filepath.IsAbs(backLink) {
		backLink = filepath.Join(target, backLink)
	}
	here, err := os.Stat(link)
	if err != nil {
		return false
	}
	there, err := os.Stat(backLink)
	return err == nil && os.SameFile(here, there)
}

// sourceExtensions end the names of files about Dockerfiles, not of templates.
var sourceExtensions = []string{".dockerignore", ".go", ".js", ".ts", ".py", ".rb", ".rs", ".java", ".md", ".txt", ".html", ".yml", ".yaml", ".json", ".sh"}

const reasonSubdirectory = "in a subdirectory; check it with -root and a baseline of its own"

// namedAfterDockerfile reports whether only the content tells if a file is a
// Dockerfile: "Dockerfile.prod" is one, "dockerfile.go" seldom.
func namedAfterDockerfile(name string) bool {
	_, ok := parserFor(name).(*parser.DockerfileParser)
	return ok && !strings.EqualFold(name, "Dockerfile") && !strings.EqualFold(name, "Containerfile")
}

// maxDirectoryEntries bounds the search below the root.
const maxDirectoryEntries = 200_000

// Read parses every supported file of a project: the workflows, the
// local actions they use, the lock files and Dockerfiles in its root. init
// records and check compares what this returns.
func Read(root, workflowDir string) ([]*parser.WorkflowFile, error) {
	workflows, err := ReadWorkflows(workflowDir)
	if err != nil {
		return nil, err
	}
	if workflows, err = readLocalActions(root, workflows); err != nil {
		return nil, err
	}
	files, notRead, err := discoverProjectFiles(root)
	if err != nil {
		return nil, err
	}
	extra, err := parseProjectFiles(files)
	if err != nil {
		return nil, err
	}
	return append(append(workflows, extra...), notRead...), nil
}

// readLocalActions adds the actions and workflows of the repository itself that
// the workflows, or other such actions, use.
func readLocalActions(root string, files []*parser.WorkflowFile) ([]*parser.WorkflowFile, error) {
	p := parser.NewWorkflowParser()
	// One file can be read as more than one kind: an action.yml may lie among
	// the workflows.
	type source struct{ kind, path string }
	seen := map[source]bool{}
	for _, wf := range files {
		seen[source{"workflow", filepath.Clean(wf.Path)}] = true
	}
	for i := 0; i < len(files); i++ { // files grows
		wf := files[i]
		for _, use := range wf.Local {
			kind, path := localUse(root, use)
			if path == "" {
				wf.Unsupported = append(wf.Unsupported, parser.UnsupportedRef{
					Ecosystem: "github_action", Raw: use, Reason: "a local action or workflow that is not in the repository",
				})
				continue
			}
			if seen[source{kind, path}] {
				continue
			}
			seen[source{kind, path}] = true
			parse := p.Parse
			if kind == "action" {
				parse = p.ParseAction
			}
			content, err := readFile(path)
			if err != nil {
				return nil, err
			}
			used, err := parse(path, content)
			if err != nil {
				return nil, err
			}
			files = append(files, used)
		}
		if wf.Dockerfile == "" {
			continue
		}
		path := filepath.Join(filepath.Dir(wf.Path), wf.Dockerfile)
		if rel, err := filepath.Rel(root, path); err != nil || !filepath.IsLocal(rel) || !isRegularFile(path) {
			wf.Unsupported = append(wf.Unsupported, parser.UnsupportedRef{
				Ecosystem: "docker", Raw: filepath.ToSlash(path), Reason: "the Dockerfile of a local action, which is not in the repository",
			})
		} else if !seen[source{"image", path}] {
			seen[source{"image", path}] = true
			content, err := readFile(path)
			if err != nil {
				return nil, err
			}
			image, err := parser.NewDockerfileParser().Parse(path, content)
			if err != nil {
				return nil, err
			}
			files = append(files, image)
		}
	}
	return files, nil
}

// localUse finds the file behind "uses: ./…": a workflow, or the action.yml in a
// directory, whatever its name.
func localUse(root, use string) (kind, path string) {
	rel := filepath.Clean(use)
	if !filepath.IsLocal(rel) {
		return "", ""
	}
	path = filepath.Join(root, rel)
	if ext := filepath.Ext(rel); (ext == ".yml" || ext == ".yaml") && isRegularFile(path) {
		return "workflow", path
	}
	for _, name := range []string{"action.yml", "action.yaml"} {
		if action := filepath.Join(path, name); isRegularFile(action) {
			return "action", action
		}
	}
	return "", ""
}

// Root decides which directory holds the project. An explicit
// root wins. Otherwise the conventional .github/workflows layout names its
// own repository root, and anything else falls back to the working
// directory, which is where a local run starts.
func Root(projectRoot, workflowDir string) string {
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
		// A named pipe or device never reaches os.Open, and a link to nowhere
		// is not "no workflow".
		if !isRegularFile(full) {
			return nil, fault.Operationalf("%s is not a regular file", full)
		}
		paths = append(paths, full)
	}

	if len(paths) == 0 {
		return nil, nil
	}

	sort.Strings(paths)
	return paths, nil
}

// ReadWorkflows parses the workflow files in a directory.
func ReadWorkflows(dir string) ([]*parser.WorkflowFile, error) {
	paths, err := discoverWorkflows(dir)
	if err != nil {
		return nil, err
	}
	return parseWorkflows(parser.NewWorkflowParser(), paths)
}

// parseWorkflows parses all workflow files.
func parseWorkflows(p parser.Parser, paths []string) ([]*parser.WorkflowFile, error) {
	var workflows []*parser.WorkflowFile
	for _, path := range paths {
		content, err := readFile(path)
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

// discoverProjectFiles lists the files in the root that are parsed, and names
// those that declare dependencies but are not read: other formats, and
// everything in a subdirectory.
func discoverProjectFiles(root string) (paths []string, notRead []*parser.WorkflowFile, err error) {
	root = filepath.Clean(root)
	real, err := filepath.EvalSymlinks(root) // the walk does not follow a link
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read project directory: %w", err)
	}
	entries := 0
	err = filepath.WalkDir(real, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("read project directory: %w", err)
		}
		if entries++; entries > maxDirectoryEntries {
			return fault.Operationalf("more than %d files under %s; pass the root of the project with -root", maxDirectoryEntries, root)
		}
		rel, err := filepath.Rel(real, path)
		if err != nil {
			return err
		}
		path = filepath.Join(root, rel)
		name := e.Name()
		if e.IsDir() {
			if rel != "." && (slices.Contains(ownDirectories, name) || isWorktree(path)) {
				return fs.SkipDir
			}
			return nil
		}
		parsed, unread := parserFor(name) != nil, declaresUnread(rel)
		if !parsed && !unread {
			return nil
		}
		reason := "a format scg does not read"
		switch inRoot := filepath.Dir(rel) == "."; {
		case parsed && inRoot && !isRegularFile(path):
			// Reading a named pipe or device hangs, and a contributor chooses
			// what lies here.
			return fault.Operationalf("%s is not a regular file", path)
		case unread: // whatever else its name or content looks like
		case parsed && namedAfterDockerfile(name) && isRegularFile(path):
			content, err := readFile(path)
			if err != nil {
				return err
			}
			isDockerfile := parser.IsDockerfile(content)
			if !isDockerfile && slices.Contains(sourceExtensions, strings.ToLower(filepath.Ext(name))) {
				return nil
			}
			if !isDockerfile {
				reason = "no Dockerfile as it is; what is made of it is not read"
				break
			}
			if inRoot {
				paths = append(paths, path)
				return nil
			}
			reason = reasonSubdirectory
		case parsed && inRoot:
			paths = append(paths, path)
			return nil
		case parsed:
			reason = reasonSubdirectory
		}
		notRead = append(notRead, &parser.WorkflowFile{Path: path, Type: "unsupported", Unsupported: []parser.UnsupportedRef{{
			Raw: filepath.ToSlash(rel), Reason: reason,
		}}})
		return nil
	})
	return paths, notRead, err
}

// parseProjectFiles reads each file with the parser for its name.
func parseProjectFiles(paths []string) ([]*parser.WorkflowFile, error) {
	var files []*parser.WorkflowFile
	for _, path := range paths {
		content, err := readFile(path)
		if err != nil {
			return nil, err
		}
		wf, err := parserFor(filepath.Base(path)).Parse(path, content)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		files = append(files, wf)
	}
	return files, nil
}
