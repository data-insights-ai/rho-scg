package parser

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// projectParsers read the files besides the workflows in which a project
// declares its dependencies.
var projectParsers = []Parser{
	NewNPMPackageParser(),
	NewPNPMLockParser(),
	NewPythonLockParser(),
	NewPyPIRequirementsParser(),
	NewGoSumParser(),
	NewCargoLockParser(),
	NewComposerLockParser(),
	NewDockerfileParser(),
}

// ForFile returns the parser for a lock file, requirements file or Dockerfile by
// its name, or nil. Workflows have their own, NewWorkflowParser.
func ForFile(name string) Parser {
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
	"yarn.lock", "bun.lock", "bun.lockb", "pdm.lock", "pylock.toml",
	"Gemfile.lock", "gradle.lockfile", "packages.lock.json",
}

// otherGoSum is what go build -modfile may use, or something else by such a name.
var otherGoSum = regexp.MustCompile(`^go\..+\.sum$`)

var composePattern = regexp.MustCompile(`(?i)^(?:docker-|podman-)?compose(?:[._-].*)?\.ya?ml$`)

// DeclaresUnread reports whether the file at a path, with slashes and relative to
// the project, declares dependencies that no parser here reads.
func DeclaresUnread(file string) bool {
	name := path.Base(file)
	return slices.Contains(unreadFiles, name) || otherGoSum.MatchString(name) && ForFile(name) == nil || composePattern.MatchString(name) ||
		path.Base(path.Dir(file)) == "requirements" && path.Ext(name) == ".txt"
}

// notOwn are directories of the version control, or of installed or generated
// files.
var notOwn = []string{
	".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", ".tox", ".nox", ".direnv",
	"__pycache__", ".cache", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".pnpm-store", ".terraform",
}

// NotOwn reports whether a directory of this name holds files that are not the
// project's: the version control's, installed or generated ones.
func NotOwn(directory string) bool { return slices.Contains(notOwn, directory) }

// ReasonGoVendor is why the modules in a vendor directory are not covered.
const ReasonGoVendor = "Go builds the copies in this directory and does not compare them with go.sum; go mod vendor makes them anew"

// GoVendors reports whether the file at a path, as DeclaresUnread takes it, is the
// list Go keeps in a vendor directory of the project.
func GoVendors(file string) bool {
	directory, name := path.Split(file)
	directories := strings.Split(strings.TrimSuffix(directory, "/"), "/")
	last := len(directories) - 1
	return name == "modules.txt" && directories[last] == "vendor" && !slices.ContainsFunc(directories[:last], NotOwn)
}

// sourceExtensions end the names of files about Dockerfiles, not of templates.
var sourceExtensions = []string{".dockerignore", ".go", ".js", ".ts", ".py", ".rb", ".rs", ".java", ".md", ".txt", ".html", ".yml", ".yaml", ".json", ".sh"}

// AboutDockerfiles reports whether a file ForFile takes for a Dockerfile is more
// likely source code or text about them, by its name: "dockerfile.go".
// IsDockerfile has the last word.
func AboutDockerfiles(name string) bool {
	return slices.Contains(sourceExtensions, strings.ToLower(path.Ext(name)))
}
