package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
)

// Commands lists the packages a shell command names for installation or
// execution, read the way somebody writes it who hides nothing: this reminds a
// person or an agent to check, it does not stop one that wants to get around it.
//
// An install without names takes what the lock file says and is no matter here.
func Commands(command, dir string) []Package {
	var out []Package
	for _, words := range split(command) {
		out = append(out, fromWords(words, dir, 0)...)
	}
	return out
}

// way is a command that installs or runs packages.
type way struct {
	words []string // the program and its subcommand
	eco   api.Ecosystem
	// runs: only the first argument is a package, the others are the program's.
	runs bool
}

var ways = func() []way {
	npm, py := api.EcoNPM, api.EcoPyPI
	var out []way
	add := func(eco api.Ecosystem, runs bool, commands ...string) {
		for _, c := range commands {
			out = append(out, way{strings.Fields(c), eco, runs})
		}
	}
	for _, sub := range []string{"install", "i", "in", "ins", "add", "isntall"} {
		add(npm, false, "npm "+sub)
	}
	add(npm, false, "pnpm add", "pnpm install", "pnpm i", "yarn add", "yarn global add", "bun add", "bun install", "bun i", "bun a")
	add(npm, true, "npx", "npm exec", "npm x", "pnpm dlx", "pnpx", "yarn dlx", "bunx", "bun x")
	add(py, false, "pip install", "pip3 install", "uv add", "uv pip install", "poetry add", "pipenv install", "pdm add", "pipx install", "uv tool install")
	add(py, true, "uvx", "uv tool run", "pipx run")
	return out
}()

// valued are the flags whose value is the next word.
var valued = map[api.Ecosystem][]string{
	api.EcoNPM: {"-C", "--dir", "--prefix", "--cwd", "-w", "--workspace", "--filter", "-F", "--tag", "--cache", "--userconfig", "--loglevel", "--omit", "--include", "-c", "--call"},
	api.EcoPyPI: {"-r", "--requirement", "-c", "--constraint", "-t", "--target", "--prefix", "--root", "--python", "-p", "--group", "-G", "--extra", "-E", "--optional",
		"--directory", "--project", "--package", "--platform", "--python-version", "--cache-dir", "--no-binary", "--only-binary", "--with-requirements"},
}

// elsewhere are the flags that name another registry than the public one.
var elsewhere = []string{"--registry", "--index-url", "-i", "--extra-index-url", "--index", "--default-index", "--find-links", "-f", "--source"}

// packageFlags name a package themselves.
var packageFlags = map[api.Ecosystem][]string{
	api.EcoNPM:  {"--package", "-p"},
	api.EcoPyPI: {"--from", "--with", "--spec"},
}

// before are programs that run the command after them.
var before = []string{"sudo", "command", "env", "time", "nice", "nohup", "exec", "corepack", "xargs", "then", "do", "else", "if", "while", "!", "{", "("}

func fromWords(words []string, dir string, depth int) []Package {
	for len(words) > 0 {
		w := words[0]
		name, _, assigned := strings.Cut(w, "=")
		if !slices.Contains(before, w) && (!assigned || !isVariable(name)) {
			break
		}
		words = words[1:]
	}
	if len(words) == 0 {
		return nil
	}
	program := strings.TrimSuffix(filepath.Base(words[0]), ".exe")
	rest := words[1:]
	switch {
	case program == "sh" || program == "bash" || program == "zsh":
		if i := slices.IndexFunc(rest, func(w string) bool { return strings.HasPrefix(w, "-") && strings.HasSuffix(w, "c") }); i >= 0 && i+1 < len(rest) && depth < 3 {
			var out []Package
			for _, inner := range split(rest[i+1]) {
				out = append(out, fromWords(inner, dir, depth+1)...)
			}
			return out
		}
		return nil
	case strings.HasPrefix(program, "python") && len(rest) > 1 && rest[0] == "-m":
		program, rest = rest[1], rest[2:]
	}

	// The longest that fits: "uv pip install" before "uv add".
	var found *way
	var args []string
	for i, w := range ways {
		if w.words[0] != program {
			continue
		}
		if after, ok := subcommand(w.words[1:], rest, w.eco); ok && (found == nil || len(w.words) > len(found.words)) {
			found, args = &ways[i], after
		}
	}
	if found == nil {
		return nil
	}
	return arguments(*found, args, dir)
}

// subcommand finds the words of sub in rest, with flags in between, and returns
// what else there is.
func subcommand(sub, rest []string, eco api.Ecosystem) (other []string, ok bool) {
	for i := 0; i < len(rest); i++ {
		switch {
		case len(sub) == 0:
			return append(other, rest[i:]...), true
		case strings.HasPrefix(rest[i], "-"):
			other = append(other, rest[i])
			if slices.Contains(valued[eco], rest[i]) && i+1 < len(rest) {
				i++
				other = append(other, rest[i])
			}
		case rest[i] == sub[0]:
			sub = sub[1:]
		default:
			return nil, false
		}
	}
	return other, len(sub) == 0
}

func arguments(w way, args []string, dir string) []Package {
	var out []Package
	foreign, named := false, false
	add := func(raw string) {
		p := Parse(w.eco, raw)
		if strings.ContainsAny(raw, "$`") {
			p.Unclear = "stands in a variable, so SCG does not know what it is"
		}
		out = append(out, p)
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, value, joined := strings.Cut(arg, "=")
		next := func() string {
			if !joined && i+1 < len(args) {
				i++
				value = args[i]
			}
			return value
		}
		switch {
		case arg == "--":
		case !strings.HasPrefix(arg, "-"):
			if w.runs && named {
				continue
			}
			if !w.runs || !local(arg, dir) {
				add(arg)
			}
			if named = true; w.runs {
				i = len(args) // the rest is for the program
			}
		case slices.Contains(elsewhere, flag):
			next()
			foreign = true
		case slices.Contains(packageFlags[w.eco], flag) && w.runs:
			for p := range strings.SplitSeq(next(), ",") {
				add(p)
			}
			named = true // what runs is a program of that package
		case w.eco == api.EcoPyPI && (flag == "-e" || flag == "--editable"):
			next() // a directory of one's own
		case slices.Contains(valued[w.eco], flag):
			next()
		}
	}
	if foreign {
		for i := range out {
			out[i].Unclear = "comes from another registry than the public one, which SCG does not read"
		}
	}
	return out
}

// local: npx runs what the project has installed already.
func local(name, dir string) bool {
	if filepath.Base(name) != name {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "node_modules", ".bin", name))
	return err == nil
}

func isVariable(s string) bool {
	for i, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}
