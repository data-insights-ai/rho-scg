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
	// writes it ("sha512-…"); empty where the file states none.
	Integrity string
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

	// Local are the actions and workflows of the repository itself this file
	// uses, as written ("./.github/actions/build").
	Local []string

	// Dockerfile is the one a local action is built from, relative to it.
	Dockerfile string
}

// sortUnsupported gives entries read from a map a fixed order.
func (wf *WorkflowFile) sortUnsupported() {
	slices.SortFunc(wf.Unsupported, func(a, b UnsupportedRef) int { return strings.Compare(a.Raw, b.Raw) })
}

// unsupported adds a declaration nothing can be recorded for.
func (wf *WorkflowFile) unsupported(ecosystem, raw, reason string) {
	wf.Unsupported = append(wf.Unsupported, UnsupportedRef{Ecosystem: ecosystem, Raw: withoutCredentials(raw), Reason: reason})
}

var (
	urlPattern      = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://\S+`)
	fragmentPattern = regexp.MustCompile(`^(?:[0-9a-f]{7,64}|(?:egg|semver|subdirectory|commit)[=:][A-Za-z0-9._^~<>=*/-]+)$`)
)

// withoutCredentials takes credentials out of the URLs in a declaration: what is
// not covered is written to scg.lock, which is committed. A query is replaced by
// a mark that changes with it.
func withoutCredentials(s string) string {
	return urlPattern.ReplaceAllStringFunc(s, func(raw string) string {
		scheme, rest, _ := strings.Cut(raw, "://")
		authority, _, _ := strings.Cut(rest, "/")
		_, port, hasPort := strings.Cut(authority, ":")
		if hasPort || strings.Contains(authority, "@") || !strings.Contains(authority, ".") {
			// There may be a password, and it may itself hold @, /, ? or #. Only
			// an @ that begins a path element belongs to a scoped package.
			for at := len(rest) - 1; at >= 0; at-- {
				if rest[at] == '@' && (at == 0 || rest[at-1] != '/' || strings.Trim(port, "0123456789") != "") {
					rest = rest[at+1:]
					break
				}
			}
		}
		rest, fragment, _ := strings.Cut(rest, "#")
		rest, query, _ := strings.Cut(rest, "?")
		out := scheme + "://" + rest
		if query != "" {
			out += fmt.Sprintf("?query-%.4x", sha256.Sum256([]byte(query)))
		}
		if fragmentPattern.MatchString(fragment) {
			out += "#" + fragment
		}
		return out
	})
}

// Parser extracts tool and secret references from CI/CD configuration files.
type Parser interface {
	// Parse extracts references from a config file's content.
	Parse(path string, content []byte) (*WorkflowFile, error)

	// Supports reports whether this parser handles the given file path.
	Supports(path string) bool
}
