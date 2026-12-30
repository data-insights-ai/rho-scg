package parser

import (
	"encoding/json/v2"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// ComposerLockParser reads composer.lock, which has for every PHP package the commit
// its version stood for. Composer does not check the files it downloads: only an
// address that has the commit in it fixes what is installed.
type ComposerLockParser struct{}

// NewComposerLockParser creates a parser for Composer's lock file.
func NewComposerLockParser() *ComposerLockParser { return &ComposerLockParser{} }

// Supports reports whether this parser handles the given file path.
func (p *ComposerLockParser) Supports(path string) bool {
	return filepath.Base(path) == "composer.lock"
}

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	// Notify is told of an installation; Packagist writes its own address there.
	Notify string          `json:"notification-url"`
	Source *composerOrigin `json:"source"`
	Dist   *composerOrigin `json:"dist"`
	// Transport can turn off encryption for the download, among others.
	Transport any `json:"transport-options"`
}

type composerOrigin struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference"`
	Checksum  string `json:"shasum"`
	// Mirrors are asked before URL.
	Mirrors []any `json:"mirrors"`
}

const packagistNotify = "https://packagist.org/downloads/"

var (
	composerNamePattern    = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	composerVersionPattern = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*([.+_-]?[0-9A-Za-z]+)*$`)
	commitPattern          = regexp.MustCompile(`^[0-9a-f]{40}$`)
	githubArchive          = regexp.MustCompile(`^/repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/zipball/([0-9a-f]{40})$`)
	bitbucketArchive       = regexp.MustCompile(`^/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/get/([0-9a-f]{40})\.zip$`)
	gitlabArchive          = regexp.MustCompile(`^/api/v4/projects/[A-Za-z0-9._%-]+/repository/archive\.zip$`)
)

// Parse extracts the packages of Packagist, those for development included.
func (p *ComposerLockParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	var lock struct {
		Packages    []composerPackage `json:"packages"`
		Development []composerPackage `json:"packages-dev"`
	}
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	wf := &WorkflowFile{Path: path, Type: "composer"}
	seen := map[string]bool{}
	for _, pkg := range append(lock.Packages, lock.Development...) {
		if pkg.Name == "" {
			return nil, fmt.Errorf("parse %s: a package without a name", path)
		}
		if pkg.Type == "metapackage" {
			continue // a list of others; Composer installs nothing of it
		}
		name := strings.ToLower(pkg.Name)
		commit, raw, reason := pkg.origin(name)
		if key := raw + " " + commit; seen[key] {
			continue
		} else {
			seen[key] = true
		}
		switch {
		case reason != "" && strings.Contains(strings.ToLower(pkg.Notify), "packagist.org"): // however it is spelled
			wf.uncheckedPublic("composer", name, raw, reason)
			continue
		case reason != "":
			wf.unsupported("composer", raw, reason)
			continue
		}
		wf.Tools = append(wf.Tools, ToolRef{
			Ecosystem: "composer", Reference: name + "@" + pkg.Version, Name: name, Version: pkg.Version, Integrity: commit,
			StepName: "dependencies", JobName: "composer-install",
		})
	}
	wf.finish("composer-install")
	return wf, nil
}

// origin returns the commit that is installed, or why none can be told. Then raw has
// all that says what is installed instead: another address is another declaration.
func (p composerPackage) origin(name string) (commit, raw, reason string) {
	raw = name + " " + p.Version + p.addresses()
	switch {
	case p.Notify != packagistNotify:
		return "", strings.TrimSpace(raw + " " + p.Notify), "not from Packagist (another repository, a path or version control), so it cannot be compared with it"
	case strings.HasPrefix(p.Version, "dev-") || strings.HasSuffix(p.Version, "-dev"):
		return "", raw, "a branch and no released version"
	case !composerNamePattern.MatchString(name) || !composerVersionPattern.MatchString(p.Version):
		return "", raw, "not the name and version of a package"
	case !empty(p.Transport):
		return "", raw, "the lock file changes how it is downloaded"
	case p.Dist == nil && p.Source == nil:
		return "", raw, "the lock file does not say where it comes from"
	}
	// Composer takes either: the archive, or with --prefer-source the repository.
	if p.Dist != nil {
		if commit = p.Dist.archived(); commit == "" {
			return "", raw, "its address does not fix which commit is downloaded, so it cannot be compared with Packagist"
		}
	}
	if p.Source != nil {
		if p.Source.Type != "git" || len(p.Source.Mirrors) > 0 || !commitPattern.MatchString(p.Source.Reference) || commit != "" && commit != p.Source.Reference {
			return "", raw, "its archive and its repository are not of one commit"
		}
		commit = p.Source.Reference
	}
	return commit, raw, ""
}

func (p composerPackage) addresses() string {
	var out strings.Builder
	for i, o := range []*composerOrigin{p.Dist, p.Source} {
		if o == nil {
			continue
		}
		out.WriteString([]string{" dist", " source"}[i])
		for _, part := range []string{o.Type, o.URL, o.Reference, o.Checksum} {
			if part != "" {
				out.WriteString(" " + part)
			}
		}
		if len(o.Mirrors) > 0 {
			out.WriteString(" " + mark("mirrors", fmt.Sprint(o.Mirrors...)))
		}
	}
	if !empty(p.Transport) {
		out.WriteString(" " + mark("options", fmt.Sprint(p.Transport)))
	}
	return out.String()
}

// empty: PHP writes an empty table as a list.
func empty(options any) bool {
	switch o := options.(type) {
	case nil:
		return true
	case map[string]any:
		return len(o) == 0
	case []any:
		return len(o) == 0
	}
	return false
}

// archived returns the commit an archive is of, by its address: the hash of a commit
// covers its content, whichever repository has it. Empty if a server could send
// anything else.
func (o composerOrigin) archived() string {
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || o.Type != "zip" || len(o.Mirrors) > 0 {
		return ""
	}
	var commit string
	switch u.Host {
	case "api.github.com":
		if m := githubArchive.FindStringSubmatch(u.EscapedPath()); m != nil && u.RawQuery == "" {
			commit = m[1]
		}
	case "bitbucket.org":
		if m := bitbucketArchive.FindStringSubmatch(u.EscapedPath()); m != nil && u.RawQuery == "" {
			commit = m[1]
		}
	case "gitlab.com":
		if gitlabArchive.MatchString(u.EscapedPath()) {
			commit, _ = strings.CutPrefix(u.RawQuery, "sha=")
		}
	}
	if commit != o.Reference || !commitPattern.MatchString(commit) {
		return ""
	}
	return commit
}
