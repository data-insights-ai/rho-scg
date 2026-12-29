// Package policy judges what is known about a package by the rules of a
// repository.
package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/repo"
	"github.com/data-insights-ai/rho-scg/parser"
)

// FileName is the policy of a repository, at its root.
const FileName = ".scg.yaml"

// Action is what to do about a package.
type Action string

const (
	Allow Action = "allow"
	Ask   Action = "ask" // a person decides
	Block Action = "block"
)

func (a Action) rank() int { return slices.Index([]Action{Allow, Ask, Block}, a) }

// Worse is the stricter of two actions.
func Worse(a, b Action) Action {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

// The rules beside the platform's notices.
const (
	// RuleNotFound: the registry has no such package or version. The name may be
	// mistyped or invented, or belong to a private registry.
	RuleNotFound = "not_found"
	// RuleUnknownHistory: how the version was published is not known.
	RuleUnknownHistory = "unknown_history"
	// RuleOtherFile: the install would take another file than the public registry
	// has under this name and version.
	RuleOtherFile = "other_file"
)

// defaults are the rules of a repository without a policy: only a file that is
// not the published one is refused, and a person hears of
// everything unusual. The rule for a young version is called like the platform's
// notice about it.
func defaults() map[string]Action {
	return map[string]Action{
		api.NoticeRecent: Ask, api.NoticeNewPublisher: Ask, api.NoticeProvenanceLost: Ask, api.NoticeInstallScript: Ask,
		api.NoticeNewDependency: Ask, api.NoticePublisherBurst: Ask, api.NoticeOffBranch: Ask,
		api.NoticeUnsigned: Ask, api.NoticeFileAdded: Ask, api.NoticeYanked: Ask, api.NoticeOtherSource: Ask, api.NoticeProvenanceInvalid: Ask,
		RuleNotFound: Ask, RuleUnknownHistory: Ask,
		RuleOtherFile: Block,
	}
}

const defaultMinimumAge = 3 * 24 * time.Hour

// Policy is what a repository demands of a package.
type Policy struct {
	// Path is the file it was read from, empty for the defaults.
	Path string
	// SHA256 is the hex digest of its text, empty for the defaults.
	SHA256     string
	MinimumAge time.Duration
	Rules      map[string]Action
	Exceptions []Exception
	// Private are the packages from registries of one's own.
	Private []Private
}

// Exception is a package somebody accepted in spite of a rule.
type Exception struct {
	// Package is ecosystem:name, or ecosystem:name@version.
	Package string `yaml:"package"`
	Rule    string `yaml:"rule"`
	Reason  string `yaml:"reason"`
	// By is who accepted it.
	By string `yaml:"by"`
	// Until is the last day it holds, as 2027-01-31; empty is for ever.
	Until string `yaml:"until"`

	end time.Time
}

// Default is the policy of a repository without one.
func Default() Policy { return Policy{MinimumAge: defaultMinimumAge, Rules: defaults()} }

// Find reads the policy of the repository that dir lies in, the default if it
// has none.
func Find(dir string) (Policy, error) {
	for _, d := range repo.Upwards(dir) {
		// A policy somebody wrote and nobody reads would protect nobody.
		other := filepath.Join(d, ".scg.yml")
		if _, err := os.Lstat(other); err == nil {
			return Policy{}, fmt.Errorf("%s has to be called %s", other, FileName)
		}
		path := filepath.Join(d, FileName)
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		f, err := os.Open(path) // a link that leads nowhere is an error
		if err != nil {
			return Policy{}, err
		}
		defer func() { _ = f.Close() }()
		p, err := read(f, true)
		if err != nil {
			return Policy{}, fmt.Errorf("%s: %w", path, err)
		}
		p.Path = path
		return p, nil
	}
	return Default(), nil
}

// MaxFile is the largest policy that is read.
const MaxFile = 1 << 20

var (
	ecosystems = []string{string(api.EcoNPM), string(api.EcoPyPI), string(api.EcoGitHubAction), string(api.EcoDocker)}
	exactNPM   = regexp.MustCompile(`^\d+\.\d+\.\d+`)
	separator  = regexp.MustCompile(`[-_.]+`)
)

// Read reads a policy from anywhere but the repository itself, such as that of an
// organization. It may not declare private packages: only who has the repository
// says where a command line sends requests with credentials of its user.
//
// What it does not understand is refused: a misspelled rule that is ignored
// protects nobody.
func Read(r io.Reader) (Policy, error) { return read(r, false) }

func read(r io.Reader, ofRepository bool) (Policy, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return Policy{}, err
	}
	if len(data) > MaxFile {
		return Policy{}, errors.New("larger than 1 MB")
	}
	if err := parser.CheckYAML(data); err != nil {
		return Policy{}, brief(err)
	}
	var file struct {
		Version    int               `yaml:"version"`
		MinimumAge string            `yaml:"minimum_age"`
		Rules      map[string]Action `yaml:"rules"`
		Exceptions []Exception       `yaml:"exceptions"`
		Private    []Private         `yaml:"private"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return Policy{}, errors.New("empty; it needs at least version: 1")
		}
		return Policy{}, brief(err)
	}
	if file.Version != 1 {
		return Policy{}, fmt.Errorf("version is %d; this scg reads version 1", file.Version)
	}
	var given map[string]any
	if err := yaml.Unmarshal(data, &given); err != nil {
		return Policy{}, err
	}
	for key, value := range given {
		if value == nil {
			return Policy{}, fmt.Errorf("nothing follows %s; leave it out for the default", key)
		}
	}
	if file.Private != nil && !ofRepository {
		return Policy{}, errors.New("private belongs into the " + FileName + " of a repository; elsewhere it could send credentials to an address their owner never chose")
	}
	p := Default()
	sum := sha256.Sum256(data)
	p.SHA256 = hex.EncodeToString(sum[:])
	if p.Private, err = readPrivate(file.Private); err != nil {
		return Policy{}, err
	}
	known := slices.Sorted(maps.Keys(p.Rules))
	if file.MinimumAge != "" {
		if p.MinimumAge, err = age(file.MinimumAge); err != nil {
			return Policy{}, fmt.Errorf("minimum_age: %w", err)
		}
	}
	for rule, action := range file.Rules {
		if _, ok := p.Rules[rule]; !ok {
			return Policy{}, fmt.Errorf("no rule %q; there are %s", rule, strings.Join(known, ", "))
		}
		if action.rank() < 0 {
			return Policy{}, fmt.Errorf("rule %s: %q is not allow, ask or block", rule, action)
		}
		p.Rules[rule] = action
	}
	for i, e := range file.Exceptions {
		eco, name, _ := strings.Cut(e.Package, ":")
		if eco == string(api.EcoPyPI) {
			e.Package = eco + ":" + strings.ToLower(separator.ReplaceAllString(name, "-"))
			if i := strings.LastIndex(name, "@"); i > 0 {
				e.Package = eco + ":" + strings.ToLower(separator.ReplaceAllString(name[:i], "-")) + name[i:]
			}
		}
		_, version, versioned := strings.Cut(strings.TrimPrefix(name, "@"), "@")
		switch {
		case versioned && (version == "" || eco == string(api.EcoNPM) && !exactNPM.MatchString(version) || eco == string(api.EcoPyPI) && (version[0] < '0' || version[0] > '9')):
			return Policy{}, fmt.Errorf("exception %d: %q names no exact version", i+1, e.Package)
		case !slices.Contains(ecosystems, eco) || name == "" || strings.ContainsAny(name, "^<>=~* |"):
			return Policy{}, fmt.Errorf("exception %d: package %q is not ecosystem:name or ecosystem:name@version, with one of the ecosystems %s and an exact version", i+1, e.Package, strings.Join(ecosystems, ", "))
		case !slices.Contains(known, e.Rule):
			return Policy{}, fmt.Errorf("exception for %s: no rule %q; there are %s", e.Package, e.Rule, strings.Join(known, ", "))
		case strings.TrimSpace(e.Reason) == "":
			return Policy{}, fmt.Errorf("exception for %s: a reason is missing", e.Package)
		}
		if e.Until != "" {
			day, err := time.Parse(time.DateOnly, e.Until)
			if err != nil {
				return Policy{}, fmt.Errorf("exception for %s: until %q is not a date like 2027-01-31", e.Package, e.Until)
			}
			e.end = day.AddDate(0, 0, 1)
		}
		p.Exceptions = append(p.Exceptions, e)
	}
	return p, nil
}

// brief shortens an error: the decoder names every value it cannot read.
func brief(err error) error {
	const most = 1000
	if text := err.Error(); len(text) > most {
		return errors.New(strings.ToValidUTF8(text[:most], "") + " ...")
	}
	return err
}

// age reads 3d, 2w or 36h.
func age(s string) (time.Duration, error) {
	for suffix, unit := range map[string]time.Duration{"h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if number, ok := strings.CutSuffix(s, suffix); ok {
			if n, err := strconv.Atoi(number); err == nil && n >= 0 && n <= 10_000 {
				return time.Duration(n) * unit, nil
			}
		}
	}
	return 0, fmt.Errorf("%q is not a time like 3d, 2w or 36h", s)
}

// Facts are what is known about a version.
type Facts struct {
	Ecosystem string
	Reference string // name@version
	// PublishedAt is zero if it is not known.
	PublishedAt time.Time
	Notices     []api.Notice
	// NotFound: its registry does not have it.
	NotFound bool
	// OtherFile: it would be installed from a file with another digest.
	OtherFile bool
	// Registry is the private one the package belongs to, empty for a public one.
	Registry string
}

// Reason is a rule that applies to a version, and what follows from it.
type Reason struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
	Action Action `json:"action"`
	// Accepted is the reason of the exception that lets it pass.
	Accepted string `json:"accepted,omitempty"`
	// AcceptedBy is who accepted it, if the exception says so.
	AcceptedBy string `json:"accepted_by,omitempty"`
}

// Verdict is the strictest action of all reasons.
type Verdict struct {
	Action  Action   `json:"action"`
	Reasons []Reason `json:"reasons,omitempty"`
}

// Judge applies the policy to a version.
func (p Policy) Judge(f Facts, now time.Time) Verdict {
	v := Verdict{Action: Allow}
	add := func(rule, detail string) {
		action, ok := p.Rules[rule]
		if !ok {
			action = Ask // a notice this scg does not know yet
		}
		r := Reason{Rule: rule, Detail: detail, Action: action}
		if action != Allow {
			if e := p.exception(f, rule, now); e != nil {
				r.Action, r.Accepted, r.AcceptedBy = Allow, e.Reason, e.By
			}
		}
		v.Reasons = append(v.Reasons, r)
		v.Action = Worse(v.Action, r.Action)
	}
	if f.NotFound {
		add(RuleNotFound, "the public registry does not have it: mistyped, invented, or from a private registry")
		return v
	}
	if f.OtherFile {
		add(RuleOtherFile, "the install would take another file than the one "+cmp.Or(f.Registry, "the public registry")+" has under this name")
	}
	if f.Registry != "" {
		return v // how it was published is known of public packages only
	}
	switch hasHistory := f.Ecosystem == string(api.EcoNPM) || f.Ecosystem == string(api.EcoPyPI); {
	case !hasHistory:
	case f.PublishedAt.IsZero():
		add(RuleUnknownHistory, "how it was published is not known")
	case now.Sub(f.PublishedAt) < p.MinimumAge:
		add(api.NoticeRecent, fmt.Sprintf("published %s ago; the minimum is %s", days(now.Sub(f.PublishedAt)), days(p.MinimumAge)))
	}
	for _, n := range f.Notices {
		if n.Kind != api.NoticeRecent { // judged above, by the age this policy asks for
			add(n.Kind, n.Detail)
		}
	}
	return v
}

func days(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%d hours", max(0, int(d.Hours())))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func (p Policy) exception(f Facts, rule string, now time.Time) *Exception {
	full := f.Ecosystem + ":" + f.Reference
	name := full
	if i := strings.LastIndex(f.Reference, "@"); i > 0 {
		name = f.Ecosystem + ":" + f.Reference[:i]
	}
	for i, e := range p.Exceptions {
		if e.Rule == rule && (e.Package == full || e.Package == name) && (e.end.IsZero() || now.Before(e.end)) {
			return &p.Exceptions[i]
		}
	}
	return nil
}
