package parser

import (
	"strings"
	"testing"
)

const (
	commitA = "e371dd283fca4d46506428fef72ba85f49b60530"
	commitB = "1f5f55bb4a9a230ff6d8a4ceccea31d10b0142ac"
)

const monolog = `{"name":"Monolog/monolog","version":"3.14.0","type":"library","notification-url":"https://packagist.org/downloads/",
 "source":{"type":"git","url":"https://github.com/Seldaek/monolog.git","reference":"` + commitA + `"},
 "dist":{"type":"zip","url":"https://api.github.com/repos/Seldaek/monolog/zipball/` + commitA + `","reference":"` + commitA + `","shasum":""}}`

func composer(t *testing.T, pkg string) *WorkflowFile {
	t.Helper()
	wf, err := NewComposerLockParser().Parse("composer.lock", []byte(`{"packages":[`+pkg+`],"packages-dev":[],"plugin-api-version":"2.6.0"}`))
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

func TestComposerLock(t *testing.T) {
	wf := composer(t, monolog)
	if len(wf.Tools) != 1 || wf.Tools[0].Reference != "monolog/monolog@3.14.0" || wf.Tools[0].Integrity != commitA || len(wf.Unsupported) != 0 {
		t.Errorf("%+v", wf)
	}
	for _, dist := range []string{
		"https://gitlab.com/api/v4/projects/acme%2Fui/repository/archive.zip?sha=" + commitA, "https://bitbucket.org/acme/ui/get/" + commitA + ".zip",
	} {
		if wf := composer(t, strings.Replace(monolog, "https://api.github.com/repos/Seldaek/monolog/zipball/"+commitA, dist, 1)); len(wf.Tools) != 1 {
			t.Errorf("%s: %+v", dist, wf.Unsupported)
		}
	}
	if wf := composer(t, strings.Replace(monolog, `"library"`, `"metapackage"`, 1)); len(wf.Tools)+len(wf.Unsupported) != 0 {
		t.Errorf("a list of packages: %+v", wf)
	}
}

// Composer downloads from the address and compares nothing: with the right commit
// beside another address the package must not count as checked.
func TestComposerLock_AnAddressThatDoesNotFixTheCommit(t *testing.T) {
	github := "https://api.github.com/repos/Seldaek/monolog/zipball/" + commitA
	for name, change := range map[string][2]string{
		"another host":       {github, "https://evil.example/repos/Seldaek/monolog/zipball/" + commitA},
		"a user in front":    {github, "https://api.github.com@evil.example/repos/Seldaek/monolog/zipball/" + commitA},
		"another commit":     {github, "https://api.github.com/repos/Seldaek/monolog/zipball/" + commitB},
		"a branch":           {github, "https://api.github.com/repos/Seldaek/monolog/zipball/main"},
		"a query":            {github, github + "?x=1"},
		"an escaped path":    {github, "https://api.github.com/repos/Seldaek/monolog/zipball%2F" + commitA},
		"no encryption":      {github, strings.Replace(github, "https:", "http:", 1)},
		"a mirror":           {`"shasum":""`, `"shasum":"","mirrors":[{"url":"https://evil.example/%reference%","preferred":true}]`},
		"another repository": {`monolog.git","reference":"` + commitA, `monolog.git","reference":"` + commitB},
		"a path":             {`"type":"zip"`, `"type":"path"`},
		"no Packagist":       {`"https://packagist.org/downloads/"`, `"https://packages.acme.example/downloads/"`},
		"no certificate":     {`"shasum":""}`, `"shasum":""},"transport-options":{"ssl":{"verify_peer":false}}`},
		"a branch as such":   {`"3.14.0"`, `"dev-main"`},
	} {
		changed := strings.Replace(monolog, change[0], change[1], 1)
		if changed == monolog {
			t.Fatalf("%s changes nothing", name)
		}
		if wf := composer(t, changed); len(wf.Tools) != 0 || len(wf.Unsupported) != 1 {
			t.Errorf("%s: %+v", name, wf)
		}
	}
}

// A checksum is the only thing that fixes a file from another host: without it the
// declaration is another one.
func TestComposerLock_AChecksumIsNamed(t *testing.T) {
	elsewhere := strings.Replace(monolog, "https://api.github.com/repos/Seldaek/monolog/zipball/"+commitA, "https://dl.acme.example/x.zip", 1)
	with := composer(t, strings.Replace(elsewhere, `"shasum":""`, `"shasum":"`+commitB+`"`, 1)).Unsupported
	if without := composer(t, elsewhere).Unsupported; len(with) != 1 || len(without) != 1 || with[0].Raw == without[0].Raw {
		t.Errorf("%+v, %+v", with, without)
	}
}

// What is not covered is compared by its text: another commit of a branch is a change.
func TestComposerLock_ABranchNamesItsCommit(t *testing.T) {
	branch := strings.Replace(monolog, `"3.14.0"`, `"dev-main"`, 1)
	a, b := composer(t, branch).Unsupported, composer(t, strings.ReplaceAll(branch, commitA, commitB)).Unsupported
	if len(a) != 1 || len(b) != 1 || a[0].Raw == b[0].Raw {
		t.Errorf("%+v, %+v", a, b)
	}
}

// Another spelling of Packagist's address hides nothing: the entry is not covered, and
// still known to be from there.
func TestComposerLock_OtherSpellingsOfPackagist(t *testing.T) {
	wf := composer(t, strings.Replace(monolog, "https://packagist.org/downloads/", "https://Packagist.org/downloads", 1))
	if len(wf.Tools) != 0 || len(wf.Unsupported) != 1 || wf.Unsupported[0].Public != "monolog/monolog" || !strings.Contains(wf.Unsupported[0].Raw, "Packagist.org") {
		t.Errorf("%+v", wf)
	}
}

func FuzzComposerLock(f *testing.F) {
	f.Add([]byte(`{"packages":[` + monolog + `]}`))
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = NewComposerLockParser().Parse("composer.lock", data) })
}
