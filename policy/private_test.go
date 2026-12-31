package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ofRepository = `
version: 1
private:
  - {package: "npm:@acme/*", registry: "https://NPM.acme.example:443/npm"}
  - {package: "npm:acme-*", registry: "https://npm.pkg.github.com/"}
  - {package: "npm:tool", registry: "http://127.0.0.1:4873"}
  - {package: "pypi:Acme_*"}
  - {package: "docker:registry.acme.example:5000/*"}
  - {package: "docker:docker.io/acme/app"}
  - {package: "go_module:github.com/Acme/*"}
  - {package: "go_module:git.acme.example"}
  - {package: "go_module:github.com/other/tool"}
  - {package: "cargo:acme_*"}
  - {package: "composer:Acme/*"}
  - {package: "composer:other/tool"}
`

func TestPrivateRegistry(t *testing.T) {
	p, err := read(strings.NewReader(ofRepository), true)
	if err != nil {
		t.Fatal(err)
	}
	const acme, github, none, public = "https://npm.acme.example/npm/", "https://npm.pkg.github.com/", "", "public"
	for declaration, want := range map[string]string{
		"npm @acme/ui": acme, "npm @acme/ui@1.0.0": acme, "npm @Acme/UI@next": acme, "npm /@acme/ui@1.0.0": acme, "npm @acme/ui@https://x.example/a@b.tgz": acme,
		"npm acme-tool@1.0.0": github, "npm tool": "http://127.0.0.1:4873/", "npm tool@1.0.0": "http://127.0.0.1:4873/",
		"npm @acmee/ui": public, "npm @other/acme-ui": public, "npm tools": public, "npm acme": public, "pypi tool": public,
		"pypi acme-lib": none, "pypi ACME.lib@1.0": none, "pypi acme__lib[x]>=1": none, "pypi acme": public,
		"docker registry.acme.example:5000/team/app:1": none, "docker Registry.acme.example:5000/app@sha256:00": none, "docker registry.acme.example/app": public,
		"docker registry.acme.example.evil.example:5000/app": public, "docker FROM registry.acme.example:5000/app x y": none, "docker --from=registry.acme.example:5000/app": none, "docker mirror.example/registry.acme.example:5000/app": none,
		"npm foo@npm:@acme/ui@1.0.0": none, "npm @acme%2fui@1.0.0": none, "npm git+ssh://git@host/acme-x": none, "npm npm:@acme/ui@1": acme,
		"pypi git+https://host/acme-x": none, "pypi -e x#egg=acme-x": none, "github_action docker://registry.acme.example:5000/x": public,
		"docker acme/app": none, "docker acme/app:1": none, "docker index.docker.io/acme/app": none, "docker acme/application": public, "docker node:20": public,
		"go_module github.com/acme/tool@v1.0.0": none, "go_module github.com/ACME/tool/v2@v2.0.0+incompatible": none, "go_module github.com/acmee/tool@v1.0.0": public, "go_module golang.org/toolchain@v0.0.1-go1.22.0.linux-amd64": public,
		"go_module git.acme.example/a/b@v1.0.0": none, "go_module git.acme.example.evil.example/a@v1.0.0": public,
		"go_module github.com/other/tool@v1.0.0": none, "go_module github.com/other/tool/v2@v2.0.0": none, "go_module github.com/other/tools@v1.0.0": public,
		"go_module x.example/a?b=github.com/acme/x@v1.0.0": none,
		"cargo acme-core@1.0.0":                            none, "cargo Acme_core": none, "cargo acme": public, "cargo acme-core 1.0.0 registry+https://x.example": none, "composer acme/ui 1.0.0 dist zip https://x.example/y": none,
		"composer acme/ui@1.0.0": none, "composer ACME/ui@v1": none, "composer acmee/ui@1.0.0": public, "composer other/tool@1.0.0": none, "composer other/tools": public,
	} {
		eco, name, _ := strings.Cut(declaration, " ")
		registry, private := p.PrivateRegistry(eco, name)
		if !private {
			registry = public
		}
		if registry != want {
			t.Errorf("%s: %q, want %q", declaration, registry, want)
		}
	}
}

func TestRead_RefusesUnclearPrivatePackages(t *testing.T) {
	for entry, want := range map[string]string{
		`{package: "npm:*", registry: "https://a.example"}`:         "not like",
		`{package: "npm:@acme*", registry: "https://a.example"}`:    "not like",
		`{package: "npm:@acme", registry: "https://a.example"}`:     "not like",
		`{package: "npm:@acme/*/x", registry: "https://a.example"}`: "not like",
		`{package: "cargo:acme", registry: "https://a.example"}`:    "npm and of images only",
		`{package: "cargo:*"}`:                                                 "not like",
		`{package: "composer:acme"}`:                                           "not like",
		`{package: "gem:acme"}`:                                                "not like",
		`{package: "docker:registry.acme.example"}`:                            "without an image",
		`{package: "docker:registry.acme.example*"}`:                           "not like",
		`{package: "docker:registry.acme.example/*", registry: "https://a.b"}`: "has to be https://registry.acme.example",
		`{package: "docker:a.example/*", registry: "https://a.example/v2"}`:    "has to be https://a.example",
		`{package: "docker:a.example/*", registry: "http://a.example"}`:        "https://",
		`{package: "docker:acme/*", registry: "https://a.example"}`:            "has to be https://docker.io",
		`{package: "pypi:acme", registry: "https://a.example"}`:                "npm and of images only",
		`{package: "go_module:a.example/*", registry: "https://a.example"}`:    "npm and of images only",
		`{package: "go_module:github.com/acme*"}`:                              "not like",
		`{package: "npm:@acme/*"}`:                                             "missing",
		`{package: "npm:@acme/*", registry: "http://a.example"}`:               "https://",
		`{package: "npm:@acme/*", registry: "http://localhost:1"}`:             "https://",
		`{package: "npm:@acme/*", registry: "ftp://a.example"}`:                "https://",
		`{package: "npm:@acme/*", registry: "https://user:pw@a.example"}`:      "plain address",
		`{package: "npm:@acme/*", registry: "https://a.example/a/../b"}`:       "plain address",
		`{package: "npm:@acme/*", registry: "https://a.example/%2e%2e/b"}`:     "plain address",
		`{package: "npm:@acme/*", registry: "https://a.example/?x=1"}`:         "plain address",
		`{package: "npm:@acme/*", registry: "https://a.example/#x"}`:           "plain address",
		`{package: "npm:@acme/*", registry: "https:///x"}`:                     "plain address",
		`{package: "npm:@acme/*", registry: "https://a.example", token: x}`:    "token",
	} {
		if _, err := read(strings.NewReader("version: 1\nprivate: ["+entry+"]"), true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", entry, err, want)
		}
	}
	many := "version: 1\nprivate:\n" + strings.Repeat("  - {package: 'pypi:acme'}\n", maxPrivate+1)
	if _, err := read(strings.NewReader(many), true); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("too many: %v", err)
	}
}

// Whoever writes the policy of an organization does not choose where the command
// line of its members sends their credentials.
func TestRead_OrganizationsDeclareNoRegistry(t *testing.T) {
	for _, text := range []string{ofRepository, "version: 1\nprivate: []"} {
		if _, err := Read(strings.NewReader(text)); err == nil || !strings.Contains(err.Error(), "of a repository") {
			t.Errorf("%q: %v", text, err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(ofRepository), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := Find(dir); err != nil || len(p.Private) != 12 {
		t.Errorf("the file of a repository: %d entries, %v", len(p.Private), err)
	}
}

// What is not covered is remembered by its name, whatever follows it.
func TestPlainName_CratesAndPHP(t *testing.T) {
	for declaration, want := range map[string]string{
		"cargo Acme_x 1.0.0 registry+https://crates.acme.example": "acme-x", "cargo acme-x@1.0.0": "acme-x",
		"composer acme/x 1.0.0 dist zip https://a.example/@x": "acme/x", "composer Acme/x@1.0.0": "acme/x",
	} {
		eco, text, _ := strings.Cut(declaration, " ")
		if got := PlainName(eco, text); got != want {
			t.Errorf("%s: %q", declaration, got)
		}
	}
}
