package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
)

func mustRead(t *testing.T, text string) Policy {
	t.Helper()
	p, err := Read(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJudge(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(-1, 0, 0)
	strict := mustRead(t, `
version: 1
minimum_age: 2w
rules: {recent: block, new_publisher: block, install_script: allow}
exceptions:
  - {package: "npm:left-pad@1.3.0", rule: new_publisher, reason: known, until: 2026-12-28}
  - {package: "npm:@acme/ui", rule: recent, reason: ours}
  - {package: "pypi:Zope.Interface@7.0", rule: yanked, reason: ours}
  - {package: "npm:gone", rule: new_publisher, reason: known, until: 2026-12-27}
`)
	facts := func(ref string, published time.Time, kinds ...string) Facts {
		f := Facts{Ecosystem: "npm", Reference: ref, PublishedAt: published}
		for _, k := range kinds {
			f.Notices = append(f.Notices, api.Notice{Kind: k, Detail: "d"})
		}
		return f
	}
	for name, tt := range map[string]struct {
		p    Policy
		f    Facts
		want Action
		why  int
	}{
		"nothing unusual":               {Default(), facts("a@1.0.0", old), Allow, 0},
		"a day old":                     {Default(), facts("a@1.0.0", now.AddDate(0, 0, -1), api.NoticeRecent), Ask, 1},
		"four days old":                 {Default(), facts("a@1.0.0", now.AddDate(0, 0, -4)), Allow, 0},
		"four days old, two weeks set":  {strict, facts("a@1.0.0", now.AddDate(0, 0, -4)), Block, 1},
		"history unknown":               {Default(), facts("a@1.0.0", time.Time{}), Ask, 1},
		"a kind of a newer platform":    {strict, facts("a@1.0.0", old, "something_new"), Ask, 1},
		"the strictest counts":          {strict, facts("a@1.0.0", old, api.NoticeUnsigned, api.NoticeNewPublisher), Block, 2},
		"allowed":                       {strict, facts("a@1.0.0", old, api.NoticeInstallScript), Allow, 1},
		"accepted, on its last day":     {strict, facts("left-pad@1.3.0", old, api.NoticeNewPublisher), Allow, 1},
		"accepted for another version":  {strict, facts("left-pad@1.3.1", old, api.NoticeNewPublisher), Block, 1},
		"accepted for another rule":     {strict, facts("left-pad@1.3.0", old, api.NoticeUnsigned), Ask, 1},
		"accepted in every version":     {strict, facts("@acme/ui@9.0.0", now), Allow, 1},
		"accepted until yesterday":      {strict, facts("gone@1.0.0", old, api.NoticeNewPublisher), Block, 1},
		"a name in another spelling":    {strict, Facts{Ecosystem: "pypi", Reference: "zope-interface@7.0", PublishedAt: old, Notices: []api.Notice{{Kind: api.NoticeYanked}}}, Allow, 1},
		"an action has no such history": {Default(), Facts{Ecosystem: "github_action", Reference: "a/b@v1"}, Allow, 0},
		"another file":                  {Default(), Facts{Ecosystem: "npm", Reference: "a@1.0.0", PublishedAt: old, OtherFile: true}, Block, 1},
		"no such package":               {Default(), Facts{Ecosystem: "npm", Reference: "expresss", NotFound: true}, Ask, 1},
	} {
		if v := tt.p.Judge(tt.f, now); v.Action != tt.want || len(v.Reasons) != tt.why {
			t.Errorf("%s: %+v; want %s for %d reasons", name, v, tt.want, tt.why)
		}
	}
}

// What is misspelled and ignored would protect nobody.
func TestRead_RefusesWhatItDoesNotUnderstand(t *testing.T) {
	for text, want := range map[string]string{
		"":                                  "empty",
		"minimum_age: 3d":                   "version",
		"version: 2":                        "version",
		"version: 1\nminimum_agee: 3d":      "minimum_agee",
		"version: 1\nminimum_age: 3 days":   "3d, 2w",
		"version: 1\nrules: {yankd: block}": "yankd",
		"version: 1\n---\nrules: {yanked: block}": "more than one",
		"version: 1\nrules:":                      "nothing follows rules",
		"version: 1\nminimum_age:":                "nothing follows minimum_age",
		"version: 1\nexceptions: [{package: 'npm:x@1', rule: yanked, reason: x}]":                "exact version",
		"version: 1\nexceptions: [{package: 'npm:@a/x@latest', rule: yanked, reason: x}]":        "exact version",
		"version: 1\nexceptions: [{package: 'npm:x@', rule: yanked, reason: x}]":                 "exact version",
		"version: 1\nexceptions: [{package: 'nmp:x', rule: yanked, reason: x}]":                  "ecosystem:name",
		"version: 1\nexceptions: [{package: 'npm:x@^1', rule: yanked, reason: x}]":               "exact version",
		"version: 1\nrules: {yanked: deny}":                                                      "deny",
		"version: 1\nexceptions: [{package: npm}]":                                               "ecosystem:name",
		"version: 1\nexceptions: [{package: 'npm:a', rule: yanked}]":                             "reason",
		"version: 1\nexceptions: [{package: 'npm:a', rule: nope, reason: x}]":                    "nope",
		"version: 1\nexceptions: [{package: 'npm:a', rule: yanked, reason: x, until: tomorrow}]": "date",
	} {
		if _, err := Read(strings.NewReader(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v; want something about %q", text, err, want)
		}
	}
}

// A pull request can change the file: a few kilobytes must not cost gigabytes.
func TestRead_RefusesWhatIsMadeToBeExpensive(t *testing.T) {
	for name, tt := range map[string]struct{ text, want string }{
		"one key many times":         {"version: 1\nrules: {" + strings.Repeat("a,", 900) + "a}", "occurs twice"},
		"the same in a second file":  {"version: 1\n---\n{" + strings.Repeat("a,", 4000) + "a}", "more than one"},
		"an alias":                   {"version: 1\nexceptions: [{package: &a 'npm:x', rule: yanked, reason: *a}]", "aliases"},
		"an error for every element": {"version: 1\nexceptions: [" + strings.Repeat("a,", 20_000) + "a]", "cannot unmarshal"},
	} {
		start := time.Now()
		_, err := Read(strings.NewReader(tt.text))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %.200v; want something about %q", name, err, tt.want)
			continue
		}
		if took := time.Since(start); len(err.Error()) > 1100 || took > time.Second {
			t.Errorf("%s: %d bytes of error after %s", name, len(err.Error()), took)
		}
	}
}

func TestFind(t *testing.T) {
	root := t.TempDir()
	repo, below := filepath.Join(root, "repo"), filepath.Join(root, "repo", "web", "src")
	for _, d := range []string{filepath.Join(repo, ".git"), below} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(dir, text string) {
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(root, "version: 1\nminimum_age: 9w") // another project's
	if p, err := Find(below); err != nil || p.Path != "" || p.MinimumAge != defaultMinimumAge {
		t.Errorf("beyond the repository: %+v, %v", p, err)
	}
	write(repo, "version: 1\nminimum_age: 1w")
	if p, err := Find(below); err != nil || p.Path != filepath.Join(repo, FileName) || p.MinimumAge != 7*24*time.Hour {
		t.Errorf("at the root of the repository: %+v, %v", p, err)
	}
	alone := filepath.Join(root, "alone")
	if err := os.Mkdir(alone, 0o755); err != nil {
		t.Fatal(err)
	}
	if p, err := Find(alone); err != nil || p.Path != "" {
		t.Errorf("a policy above a directory without a repository: %+v, %v", p, err)
	}
	if err := os.Symlink("nowhere", filepath.Join(alone, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(alone); err == nil {
		t.Error("a link that leads nowhere was taken for no policy")
	}
	if err := os.Rename(filepath.Join(alone, FileName), filepath.Join(alone, ".scg.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(alone); err == nil {
		t.Error("a misnamed policy was ignored")
	}
	write(repo, "version: 9")
	if _, err := Find(below); err == nil {
		t.Error("a policy that cannot be read was replaced by the default")
	}
}

// What the documentation shows has to work.
func TestDocumentedPolicy(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "docs", "before-install.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(doc), "```yaml\n")
	example, _, _ := strings.Cut(rest, "```")
	if p := mustRead(t, example); len(p.Exceptions) != 1 || p.Rules[RuleOtherFile] != Block {
		t.Errorf("%+v", p)
	}
}

func TestExceptions_InEveryEcosystem(t *testing.T) {
	for _, name := range []string{"go_module:golang.org/x/net@v0.30.0", "cargo:serde", "composer:monolog/monolog@3.14.0"} {
		if _, err := Read(strings.NewReader("version: 1\nexceptions:\n  - {package: \"" + name + "\", rule: recent, reason: known}\n")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
