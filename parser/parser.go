// Package parser extracts tool and secret references from CI/CD configuration files.
package parser

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ToolRef represents a tool reference found in a CI/CD config file.
type ToolRef struct {
	// Ecosystem identifies the dependency ecosystem (e.g. "github_action").
	Ecosystem string

	// Reference is the full reference string (e.g. "actions/checkout@v4").
	Reference string

	// Owner is the tool owner (e.g. "actions").
	Owner string

	// Name is the tool name (e.g. "checkout").
	Name string

	// Version is the version or tag (e.g. "v4").
	Version string

	// StepName is the name of the step using this tool.
	StepName string

	// JobName is the name of the job containing the step.
	JobName string

	// Integrity is the digest a lock file demands of the artifact, as npm
	// ("sha512-…") or Go ("h1:…") writes it; empty where the file states none.
	Integrity string

	// Address is where a lock file takes an npm package from, if that is not
	// the place the registry keeps this version.
	Address string

	// Host is the host of the address a lock file states for an npm package, with
	// its port, in small letters; empty if it states none.
	Host string
	// File is that address in the form of FileOf.
	File string

	// Commit is what GitHub's workflow lock file fixes an action to.
	Commit string

	// Index is where a Python lock file takes a package from, empty if it does not say.
	Index string
	// SHA256 are the digests it accepts of the files of a Python package: one of a file
	// for which it states none is empty. There are none if it does not list the files.
	SHA256 []string
}

// SecretRef represents a secret reference found in a CI/CD config file.
type SecretRef struct {
	// Name is the secret name (e.g. "GITHUB_TOKEN").
	Name string

	// Source indicates where the secret comes from (e.g. "secrets", "env").
	Source string

	// StepName is the name of the step referencing this secret.
	StepName string

	// JobName is the name of the job containing the step.
	JobName string
}

// StepDef defines a step within a CI/CD job.
type StepDef struct {
	Name  string
	Job   string
	Order int
}

// UnsupportedRef is a declaration the parser recognized but cannot reduce
// to one immutable reference: a version range, a dependency without a
// version, a source the resolver does not cover. It is reported rather than
// dropped, because a silently skipped dependency reads as a covered one.
type UnsupportedRef struct {
	// Ecosystem the declaration belongs to, when it is known.
	Ecosystem string

	// Raw is the declaration as written, for the reader to find it again.
	Raw string

	// Reason says why it is not in the baseline, in the reader's terms.
	Reason string

	// Name, Version, Host and File are those of ToolRef, for an npm package. Local is a
	// file or directory of the project, from no host.
	Name    string `json:"-"`
	Version string `json:"-"`
	Host    string `json:"-"`
	File    string `json:"-"`
	Local   bool   `json:"-"`

	// Public is the name of a crate or PHP package the lock file takes from the public
	// registry.
	Public string `json:"-"`

	// Tool is a Python package from another index than PyPI, for whoever reads that one.
	Tool *ToolRef `json:"-"`
}

// UnclearEntry is an entry of an npm lock file in a form scg does not know exactly, so
// that the package manager may install something else than Tools and Unsupported say.
type UnclearEntry struct {
	Raw, Reason string
	// Name and Installed are set if the entry is clear but for this: a package is
	// installed under the name of another, or comes inside another. That is common, and
	// matters only where one of the names must come from a certain registry.
	Name, Installed string
}

// WorkflowFile represents a parsed CI/CD workflow file.
type WorkflowFile struct {
	// Path is the file path relative to the repository root.
	Path string

	// Type identifies the CI/CD system (e.g. "github_actions").
	Type string

	// Tools are all tool references found in the workflow.
	Tools []ToolRef

	// Secrets are all secret references found in the workflow.
	Secrets []SecretRef

	// Steps are all step definitions across all jobs.
	Steps []StepDef

	// Unsupported are declarations this parser recognized but did not
	// record. Callers report them; they are not findings and not coverage.
	Unsupported []UnsupportedRef

	// Unclear are the entries to refuse where it matters who supplies a package. They
	// stand in Tools or Unsupported too.
	Unclear []UnclearEntry `json:"-"`

	// Local are the actions and workflows of the repository itself this file
	// uses, as written ("./.github/actions/build").
	Local []string

	// LocalCrates are the packages of a Cargo.lock without a source. Whoever has the
	// repository can tell which lie in it.
	LocalCrates []string

	// Dockerfile is the one a local action is built from, relative to it.
	Dockerfile string
}

// sortUnsupported gives such entries read from a map a fixed order.
func (wf *WorkflowFile) sortUnsupported() {
	slices.SortFunc(wf.Unsupported, func(a, b UnsupportedRef) int { return strings.Compare(a.Raw, b.Raw) })
	slices.SortFunc(wf.Unclear, func(a, b UnclearEntry) int { return strings.Compare(a.Raw+a.Reason, b.Raw+b.Reason) })
}

// unsupported adds a declaration nothing can be recorded for.
func (wf *WorkflowFile) unsupported(ecosystem, raw, reason string) {
	wf.Unsupported = append(wf.Unsupported, UnsupportedRef{Ecosystem: ecosystem, Raw: withoutCredentials(raw), Reason: reason})
}

// uncheckedPublic adds one of a package from the public registry.
func (wf *WorkflowFile) uncheckedPublic(ecosystem, name, raw, reason string) {
	wf.unsupported(ecosystem, raw, reason)
	wf.Unsupported[len(wf.Unsupported)-1].Public = name
}

var (
	urlPattern      = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://\S+`)
	userPattern     = regexp.MustCompile(`(^|[\s/@])([^\s/:@]+:[^\s@]+)@(\S*)`)
	fragmentPattern = regexp.MustCompile(`^(?:[0-9a-f]{7,64}|(?:egg|semver|subdirectory|commit)[=:][A-Za-z0-9._^~<>=*/-]+)$`)
)

// withoutCredentials takes credentials out of the URLs in a declaration: what is
// not covered is written to scg.lock, which is committed. Everything else that is
// left out leaves a mark that changes with it: two addresses never look the same.
func withoutCredentials(s string) string {
	s = urlPattern.ReplaceAllStringFunc(s, func(raw string) string {
		scheme, rest, _ := strings.Cut(raw, "://")
		end := strings.IndexAny(rest, "/\\?#")
		if end < 0 {
			end = len(rest)
		}
		host, path := rest[:end], rest[end:]
		host = host[strings.LastIndex(host, "@")+1:] // the user, before the host
		marks := ""
		// Where the host is none, or has a port, the user may have written a
		// password with one of the characters above. An @ that begins a path
		// element belongs to a scoped package.
		if _, port, hasPort := strings.Cut(host, ":"); hasPort || !strings.Contains(host, ".") {
			for at := len(path) - 1; at > 0; at-- {
				next, _, _ := strings.Cut(path[at+1:], "/")
				if path[at] == '@' && (path[at-1] != '/' || strings.Trim(port, "0123456789") != "" || strings.Contains(next, ".")) {
					marks = mark("before", host+path[:at])
					host, path = path[at+1:], ""
					break
				}
			}
		}
		address, fragment, _ := strings.Cut(host+path, "#")
		address, query, _ := strings.Cut(address, "?")
		if query != "" {
			marks += mark("query", query)
		}
		if fragmentPattern.MatchString(fragment) {
			marks += "#" + fragment
		} else if fragment != "" {
			marks += mark("fragment", fragment)
		}
		return scheme + "://" + address + marks
	})
	// What is no proper URL: "user:password@host".
	return userPattern.ReplaceAllStringFunc(s, func(found string) string {
		if m := userPattern.FindStringSubmatch(found); !strings.HasPrefix(m[3], "sha256:") {
			return m[1] + strings.TrimPrefix(mark("before", m[2]), "?") + "@" + m[3]
		}
		return found
	})
}

func mark(what, left string) string {
	return fmt.Sprintf("?%s-%.16x", what, sha256.Sum256([]byte(left)))
}

// Parser extracts tool and secret references from CI/CD configuration files.
type Parser interface {
	// Parse extracts references from a config file's content.
	Parse(path string, content []byte) (*WorkflowFile, error)

	// Supports reports whether this parser handles the given file path.
	Supports(path string) bool
}
