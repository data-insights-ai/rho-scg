package install

import (
	"regexp"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
)

// tool is a program that installs or runs packages, with the flags that matter.
// They differ between programs: -w names a workspace for npm and is a switch for
// pnpm, -f forces npm and names an index for pip.
type tool struct {
	eco api.Ecosystem
	// installs, runs and creates are its subcommands. Of one that runs a package
	// only the first argument is one; one that creates a project runs create-NAME.
	installs, runs, creates []string
	// valued are the flags whose value is the next word, elsewhere those that
	// name another registry, packages those that name a package.
	valued, elsewhere, packages []string
	// chdir are those of valued that name the project's directory.
	chdir []string
	// newer are the flags that take a version nobody would get without them.
	newer []string
	// clusters: short flags may be written together, the last with a value.
	clusters bool
	// local are the flags that take a directory of one's own instead of a package.
	local []string
	// exact are the flags that name the version.
	exact []string
	// ranged are the subcommands that take an older version where the project says so.
	ranged []string
}

var pipFlags = tool{
	valued: []string{
		"-r", "--requirement", "-c", "--constraint", "-t", "--target", "--platform", "--python-version", "--implementation", "--abi", "--root", "--prefix",
		"--src", "-C", "--config-settings", "--global-option", "--no-binary", "--only-binary", "--progress-bar", "--root-user-action", "--report", "--group",
		"--upgrade-strategy", "--python", "--log", "--keyring-provider", "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert",
		"--client-cert", "--cache-dir", "--use-feature", "--use-deprecated", "-e", "--editable",
	},
	elsewhere: []string{"-i", "--index-url", "--extra-index-url", "-f", "--find-links"},
	newer:     []string{"--pre"},
}

var uvFlags = tool{
	valued: []string{
		"-r", "--requirement", "--requirements", "-c", "--constraint", "--constraints", "--group", "--optional", "--extra", "--package", "--script", "-p", "--python",
		"--directory", "--project", "--config-file", "--cache-dir", "--color", "--index-strategy", "--keyring-provider", "--resolution", "--prerelease", "--exclude-newer",
		"--link-mode", "-C", "--config-setting", "--env-file", "--rev", "--tag", "--branch", "--bounds", "--marker", "-m", "-P", "--upgrade-package", "--with-requirements",
		"--with-editable", "-e", "--editable", "-t", "--target", "--prefix", "--no-binary-package", "--no-build-package", "--python-platform", "--refresh-package",
		"--reinstall-package", "--allow-insecure-host",
	},
	elsewhere: []string{"-i", "--index-url", "--extra-index-url", "--index", "--default-index", "-f", "--find-links"},
	packages:  []string{"--with", "-w", "--from"},
	newer:     []string{"--prerelease", "--pre"},
	chdir:     []string{"--directory", "--project"},
}

var npmInstalls = []string{"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "install-test", "it"}

var tools = map[string]tool{
	"npm": {
		eco:      api.EcoNPM,
		installs: npmInstalls,
		runs:     []string{"exec", "x"}, creates: []string{"create", "init", "innit"},
		valued: []string{
			"--prefix", "-C", "-w", "--workspace", "--tag", "--omit", "--include", "--cache", "--userconfig", "--globalconfig", "--loglevel", "--install-strategy", "--before",
			"--otp", "--script-shell", "--location", "--depth", "--cpu", "--os", "--libc", "--fetch-timeout", "--maxsockets", "-c", "--call",
		},
		elsewhere: []string{"--registry"}, packages: []string{"--package", "-p"}, newer: []string{"--before"}, chdir: []string{"--prefix", "-C"}, ranged: npmInstalls,
	},
	"npx": {
		eco: api.EcoNPM, runs: []string{""}, valued: []string{"-c", "--call", "-w", "--workspace", "--cache", "--prefix", "-C"},
		elsewhere: []string{"--registry"}, packages: []string{"--package", "-p"}, chdir: []string{"--prefix", "-C"},
	},
	"pnpm": {
		eco: api.EcoNPM, installs: []string{"add", "install", "i"}, runs: []string{"dlx"}, creates: []string{"create"},
		valued:    []string{"-C", "--dir", "--filter", "-F", "--filter-prod", "--store-dir", "--virtual-store-dir", "--loglevel", "--reporter", "-c", "--allow-build", "--modules-dir"},
		elsewhere: []string{"--registry"}, packages: []string{"--package"}, chdir: []string{"-C", "--dir"},
	},
	"pnpx": {eco: api.EcoNPM, runs: []string{""}, valued: []string{"-C", "--dir"}, packages: []string{"--package"}, chdir: []string{"-C", "--dir"}},
	"yarn": {
		eco: api.EcoNPM, installs: []string{"add", "global add"}, runs: []string{"dlx"}, creates: []string{"create"},
		valued: []string{"--cwd", "--modules-folder", "--cache-folder", "--mutex", "--network-timeout", "--mode"}, elsewhere: []string{"--registry"}, packages: []string{"-p", "--package"}, chdir: []string{"--cwd"},
	},
	"bun": {
		eco: api.EcoNPM, installs: []string{"add", "a", "install", "i"}, runs: []string{"x"}, creates: []string{"create", "c"},
		valued: []string{"--cwd", "-c", "--config", "--cache-dir", "--backend", "--network-concurrency", "--concurrent-scripts", "--filter"}, elsewhere: []string{"--registry"}, packages: []string{"-p", "--package"}, chdir: []string{"--cwd"},
	},
	"bunx": {eco: api.EcoNPM, runs: []string{""}, packages: []string{"-p", "--package"}},
	"pip": {
		eco: api.EcoPyPI, installs: []string{"install"}, valued: pipFlags.valued, elsewhere: pipFlags.elsewhere, newer: pipFlags.newer,
	},
	"uv": {
		eco: api.EcoPyPI, installs: []string{"add", "pip install", "tool install"}, runs: []string{"tool run"},
		valued: uvFlags.valued, elsewhere: uvFlags.elsewhere, packages: uvFlags.packages, newer: uvFlags.newer, chdir: uvFlags.chdir,
	},
	"uvx": {eco: api.EcoPyPI, runs: []string{""}, valued: uvFlags.valued, elsewhere: uvFlags.elsewhere, packages: uvFlags.packages, newer: uvFlags.newer, chdir: uvFlags.chdir},
	"poetry": {
		eco: api.EcoPyPI, clusters: true, installs: []string{"add"}, valued: []string{"-G", "--group", "-E", "--extras", "--python", "--platform", "--markers", "--optional", "-C", "--directory", "-P", "--project"},
		elsewhere: []string{"--source"}, newer: []string{"--allow-prereleases"}, chdir: []string{"-C", "--directory", "-P", "--project"},
	},
	"pipenv": {
		eco: api.EcoPyPI, installs: []string{"install"}, valued: []string{"-r", "--requirements", "--python", "--categories", "-e", "--editable", "--extra-pip-args"},
		elsewhere: []string{"-i", "--index", "--pypi-mirror"}, newer: []string{"--pre"},
	},
	"pdm": {
		eco: api.EcoPyPI, clusters: true, installs: []string{"add"}, valued: []string{"-G", "--group", "-p", "--project", "-e", "--editable", "-L", "--lockfile", "--venv"}, newer: []string{"--prerelease", "--pre"}, chdir: []string{"-p", "--project"},
	},
	"pipx": {
		eco: api.EcoPyPI, installs: []string{"install"}, runs: []string{"run"}, valued: []string{"--python", "--suffix", "--pip-args", "--preinstall"},
		elsewhere: []string{"-i", "--index-url"}, packages: []string{"--spec"},
	},
	"cargo": {
		eco: api.EcoCargo, installs: []string{"add", "install", "binstall", "update"}, ranged: []string{"add"},
		valued: []string{
			"-F", "--features", "--rename", "--manifest-path", "-p", "--package", "--color", "-Z", "--target", "--target-dir", "--lockfile-path", "--version", "--vers",
			"--root", "--profile", "-j", "--jobs", "--bin", "--example", "--branch", "--tag", "--rev", "--base", "-C", "--path", "--message-format",
			"--targets", "--install-path", "--pkg-fmt", "--bin-dir", "--strategies", "--disable-strategies", "--log-level", "--github-token", "--min-tls-version", // of binstall
		},
		elsewhere: []string{"--git", "--registry", "--index", "--config", "--pkg-url"}, chdir: []string{"-C", "--manifest-path"}, local: []string{"--path"}, exact: []string{"--version", "--vers"},
	},
	"cargo-binstall": {eco: api.EcoCargo, installs: []string{""}, valued: []string{"--version", "--targets", "--root", "--install-path", "-j", "--jobs", "--pkg-fmt", "--bin-dir", "--strategies", "--disable-strategies", "--log-level", "--github-token", "--min-tls-version"}, elsewhere: []string{"--git", "--registry", "--index", "--manifest-path", "--pkg-url"}, exact: []string{"--version"}},
	"composer": {
		eco: api.EcoComposer, installs: []string{"require", "global require", "update", "global update"}, ranged: []string{"require"}, creates: []string{"create-project"},
		valued:    []string{"-d", "--working-dir", "--ignore-platform-req", "--prefer-install", "--apcu-autoloader-prefix", "--audit-format", "-s", "--stability"},
		elsewhere: []string{"--repository", "--repository-url"}, newer: []string{"-s", "--stability", "--prefer-lowest"}, packages: []string{"--with"}, chdir: []string{"-d", "--working-dir"},
	},
}

var versioned = regexp.MustCompile(`^(pip|py(?:thon)?|composer-?)[0-9.]*$`)

// program is the name a path and a version stand for.
func program(word string) string {
	name := word[strings.LastIndexAny(word, `/\`)+1:]
	name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".exe"), ".cmd"), ".phar")
	if m := versioned.FindStringSubmatch(name); m != nil {
		if m[1] == "py" { // of Windows
			return "python"
		}
		return strings.TrimSuffix(m[1], "-")
	}
	return name
}

// wrapper is a program that runs the command after its own flags.
type wrapper struct {
	valued []string
	skip   int      // how many words of its own follow, as the time of timeout
	chdir  []string // the flags that start the command in another directory
	block  bool     // a word of the shell that makes a loop, a condition or a function
}

var wrappers = map[string]wrapper{
	"sudo": {valued: []string{"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t", "--user", "--group", "--host", "--prompt", "--chdir", "--chroot"}, chdir: []string{"-D", "--chdir", "-R", "--chroot", "-i", "--login"}}, "doas": {valued: []string{"-u", "-C"}},
	"env": {valued: []string{"-u", "--unset", "-C", "--chdir"}, chdir: []string{"-C", "--chdir"}}, "nice": {valued: []string{"-n"}}, "ionice": {valued: []string{"-c", "-n", "-p"}},
	"timeout": {valued: []string{"-s", "--signal", "-k", "--kill-after"}, skip: 1}, "gtimeout": {valued: []string{"-s", "--signal", "-k", "--kill-after"}, skip: 1},
	"xargs": {valued: []string{"-n", "-I", "-P", "-L", "-d", "-a", "-s", "-E", "-J", "-R"}}, "stdbuf": {valued: []string{"-i", "-o", "-e"}},
	"command": {}, "time": {}, "nohup": {}, "exec": {}, "corepack": {}, "setsid": {},
	"php": {valued: []string{"-d", "-c"}}, "ddev": {}, "lando": {}, "sail": {}, "symfony": {}, // these run composer and others
	"!": {}, "then": {block: true}, "do": {block: true}, "else": {block: true}, "elif": {block: true}, "if": {block: true}, "while": {block: true}, "until": {block: true}, "{": {block: true},
}

// environments run a command that installs into them, after flags of their own.
// Those of uv may name packages.
var environments = map[string][]string{"uv": {"run"}, "poetry": {"run"}, "pdm": {"run"}, "pipenv": {"run"}, "pnpm": {"exec"}, "yarn": {"exec"}}

func hasFlag(list []string, flag string) bool { return slices.Contains(list, flag) }
