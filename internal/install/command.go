package install

import (
	"cmp"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
)

// Commands lists the packages a shell command names for installation or
// execution, read the way somebody writes it who hides nothing: this reminds a
// person or an agent to check, it does not stop one that wants to get around it.
//
// An install without names takes what the lock file says and is no matter here,
// nor is a directory or file of one's own.
func Commands(command, dir string) []Package {
	r := reader{dir: dir}
	r.read(command, 0)
	for i, p := range r.found {
		if p.Dir == nowhere || r.moved && r.blocks {
			r.found[i].Dir, r.found[i].Unclear = dir, cmp.Or(p.Unclear, inUnknown)
		}
	}
	return slices.DeleteFunc(r.found, func(p Package) bool { return p.Local })
}

// reader walks through the commands of a line.
type reader struct {
	dir     string
	foreign bool // an exported variable names another registry
	moved   bool // something changes the directory
	blocks  bool // there are loops, conditions or functions: what runs, and in which order, is not known
	found   []Package
}

const maxNested = 3

const (
	inVariable = "stands in a variable or comes from another command, so SCG does not know what it is"
	otherIndex = "comes from another registry than the public one, which SCG does not read"
	preRelease = "may be another version than the newest because of a flag; name an exact one"
	inUnknown  = "would be installed in a directory SCG cannot tell from the command, so it does not know which policy applies"
	keepsRange = "stands in package.json already, so npm takes a version in its range; name an exact one"
)

func (r *reader) read(command string, depth int) {
	shells := []string{r.dir} // where this shell and those of ( ) began
	before, joined := r.dir, false
	for _, words := range split(command) {
		n := len(shells) - 1
		switch words[0] {
		case subshell:
			shells = append(shells, r.dir)
		case subshellEnd:
			if n > 0 {
				r.dir, shells = shells[n], shells[:n]
			}
			before = r.dir
		case background: // all since the last ; ran in a shell of its own
			if r.dir != shells[n] {
				r.dir = nowhere
			}
		case pipe, otherwise:
			if r.dir != before {
				r.dir = nowhere
			}
			joined = true
			continue
		default:
			before = r.dir
			r.command(words, r.foreign, depth)
			if joined && r.dir != before {
				r.dir = nowhere
			}
		}
		joined = false
	}
}

// nowhere is a directory that cannot be told from the command. No path has a zero
// byte, so nothing is found there. SCG follows only what it surely understands:
// cd with a literal directory, and one directory flag of the program that installs.
const nowhere = "\x00"

// in is where path leads from dir.
func in(dir, path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			dir, path = home, "./"+rest
		}
	}
	switch {
	case path == "" || path[0] == '-' || strings.ContainsAny(path, "$`~*?[{"):
		return nowhere
	case filepath.IsAbs(path):
		return path
	case dir == nowhere, path[0] == '/' || path[0] == '\\': // on Windows, where only the shell knows of which drive
		return nowhere
	}
	return filepath.Join(dir, path)
}

// follow is where t works after a flag. from is where it was started, dir what the
// flags before say.
func (t tool) follow(from, dir, flag, value string, joined bool) string {
	switch {
	case hasFlag(t.chdir, flag):
		if flag == "--manifest-path" {
			value = filepath.Dir(value)
		}
		if dir != from || joined && strings.HasPrefix(value, "~") { // two of them, or a ~ the shell leaves
			return nowhere
		}
		return in(from, value)
	case holds(t.chdir, flag):
		return nowhere
	}
	return dir
}

// holds reports whether short flags written together, or with their value, may
// contain one of flags.
func holds(flags []string, word string) bool {
	return !strings.HasPrefix(word, "--") && slices.ContainsFunc(flags, func(f string) bool {
		return len(f) == 2 && strings.Contains(word, f[1:])
	})
}

// dirVariable are the variables that lead cd or a package manager to another directory.
var dirVariable = regexp.MustCompile(`(?i)^(home|cdpath|npm_config_(local_)?prefix|uv_project|uv_working_dir(ectory)?|composer(_home)?|cargo_home)$`)

// indexVariable are the variables that name a registry for npm, pip, uv or cargo.
var indexVariable = regexp.MustCompile(`(?i)^(p?npm_config_.*registry|bun_config_.*registry|yarn_.*registry.*|cargo_registry_default|(pip|uv)_.*(index|find_links).*)$`)

func (r *reader) command(words []string, foreign bool, depth int) {
	piped := false                // the arguments come from standard input
	wrapped, away := false, false // something stands before the program, or starts it elsewhere
	for len(words) > 0 {
		name, _, assigned := strings.Cut(words[0], "=")
		if assigned && isVariable(name) {
			foreign, wrapped = foreign || indexVariable.MatchString(name), true
			if dirVariable.MatchString(name) {
				r.dir = nowhere
			}
			words = words[1:]
			continue
		}
		w, ok := wrappers[program(words[0])]
		if !ok {
			break
		}
		piped, wrapped = piped || words[0] == "xargs", true
		r.blocks = r.blocks || w.block
		words = words[1:]
		for len(words) > 0 && strings.HasPrefix(words[0], "-") {
			flag, _, _ := strings.Cut(words[0], "=")
			away = away || hasFlag(w.chdir, flag) || holds(w.chdir, flag)
			n := 1
			if hasFlag(w.valued, words[0]) {
				n = 2
			}
			words = words[min(n, len(words)):]
		}
		words = words[min(w.skip, len(words)):]
	}
	if len(words) == 0 {
		return
	}
	if away {
		defer func(dir string) { r.dir = dir }(r.dir)
		r.dir = nowhere
	}
	name, rest := program(words[0]), words[1:]
	switch name {
	case "case", "function":
		r.blocks = true
		return
	case ".", "source":
		if len(rest) > 0 && slices.Contains([]string{"activate", "nvm.sh"}, program(rest[0])) {
			return // these stay where they are
		}
		r.dir, r.moved = nowhere, true
		return
	case "cd":
		if r.moved = true; len(rest) == 1 && !wrapped {
			r.dir = in(r.dir, rest[0])
			return
		}
		r.dir = nowhere
		return
	case "pushd", "popd", "eval", "builtin":
		r.dir, r.moved = nowhere, true
		return
	case "export":
		for _, w := range rest {
			variable, _, ok := strings.Cut(w, "=")
			r.foreign = r.foreign || ok && indexVariable.MatchString(variable)
			if dirVariable.MatchString(variable) {
				r.dir = nowhere
			}
		}
		return
	case "sh", "bash", "zsh", "dash":
		if i := slices.IndexFunc(rest, func(w string) bool {
			return strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.HasSuffix(w, "c")
		}); i >= 0 && i+1 < len(rest) && depth < maxNested {
			dir := r.dir
			r.read(rest[i+1], depth+1)
			r.dir = dir
		}
		return
	case "rustup":
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			rest = rest[1:]
		}
		if len(rest) > 1 && rest[0] == "run" {
			rest = slices.DeleteFunc(slices.Clone(rest[1:]), func(w string) bool { return w == "--install" })
			r.started(rest[min(1, len(rest)):], r.dir, foreign, depth+1)
		}
		return
	case "volta", "conda", "mamba", "micromamba":
		if len(rest) > 0 && rest[0] == "run" && depth < maxNested {
			r.inside(tool{valued: []string{"-n", "--name", "-p", "--prefix", "--cwd", "--node", "--npm", "--yarn", "--pnpm"}, chdir: []string{"--cwd"}}, rest[1:], foreign, depth)
		}
		return
	case "python":
		if i := slices.Index(rest, "-m"); i >= 0 && i+1 < len(rest) && !slices.ContainsFunc(rest[:i], func(w string) bool { return !strings.HasPrefix(w, "-") }) {
			name, rest = rest[i+1], rest[i+2:]
		}
	}
	t, ok := tools[name]
	if !ok {
		return
	}
	switch name {
	case "cargo":
		if len(rest) > 0 && strings.HasPrefix(rest[0], "+") { // a toolchain
			rest = rest[1:]
		}
	case "composer":
		rest = composerCommand(rest)
	}
	if name == "yarn" && len(rest) > 2 && rest[0] == "workspace" {
		rest = rest[2:]
	}
	before := len(r.found)
	installs := r.tool(name, t, rest, foreign, depth)
	if piped && installs && len(r.found) == before {
		r.found = append(r.found, Package{Ecosystem: t.eco, Raw: "what xargs passes on", Unclear: inVariable, Dir: r.dir})
	}
	if foreign {
		for i := before; i < len(r.found); i++ {
			r.found[i].Unclear = otherIndex
		}
	}
}

// tool reads the arguments of a program and reports whether it installs.
func (r *reader) tool(name string, t tool, rest []string, foreign bool, depth int) bool {
	for _, sub := range environments[name] {
		if after, ok := subcommand([]string{sub}, rest, t); ok && depth < maxNested {
			r.inside(t, after, foreign, depth)
			return false
		}
	}
	for _, kind := range []struct {
		subs         []string
		runs, create bool
	}{{t.installs, false, false}, {t.runs, true, false}, {t.creates, true, true}} {
		for _, sub := range kind.subs {
			if after, ok := subcommand(strings.Fields(sub), rest, t); ok {
				r.arguments(t, after, sub, kind.runs, kind.create)
				return true
			}
		}
	}
	return false
}

// inside reads uv run and the like: flags, then a command.
func (r *reader) inside(t tool, args []string, foreign bool, depth int) {
	before, dir := len(r.found), r.dir
	var run []string
	for i := 0; i < len(args) && run == nil; i++ {
		flag, value, joined := strings.Cut(args[i], "=")
		switch {
		case args[i] == "--":
		case !strings.HasPrefix(flag, "-"):
			run = args[i:]
		case hasFlag(t.packages, flag), hasFlag(t.valued, flag), hasFlag(t.elsewhere, flag):
			if !joined && i+1 < len(args) {
				i++
				value = args[i]
			}
			dir = t.follow(r.dir, dir, flag, value, joined)
			if hasFlag(t.packages, flag) {
				for p := range strings.SplitSeq(value, ",") {
					r.found = append(r.found, parseWord(t.eco, p))
				}
			}
			foreign = foreign || hasFlag(t.elsewhere, flag)
		default:
			dir = t.follow(r.dir, dir, flag, value, joined)
		}
	}
	for i := before; i < len(r.found); i++ {
		r.found[i].Dir = dir
	}
	r.started(run, dir, foreign, depth+1)
}

// started reads a command that a program runs, which has been sent to dir. Whether
// it starts the command there as well differs between programs.
func (r *reader) started(words []string, dir string, foreign bool, depth int) {
	defer func(dir string) { r.dir = dir }(r.dir)
	if dir != r.dir {
		r.dir = nowhere
	}
	if len(words) > 0 {
		r.command(words, foreign, depth)
	}
}

// subcommand finds the words of sub in rest, with flags in between, and returns
// what else there is.
func subcommand(sub, rest []string, t tool) (other []string, ok bool) {
	for i := 0; i < len(rest); i++ {
		switch {
		case len(sub) == 0:
			return append(other, rest[i:]...), true
		case strings.HasPrefix(rest[i], "-"):
			other = append(other, rest[i])
			names := hasFlag(t.packages, rest[i]) && (rest[i] != "-p" || t.eco != api.EcoNPM) // npm -p is a switch
			if (hasFlag(t.valued, rest[i]) || hasFlag(t.elsewhere, rest[i]) || names) && i+1 < len(rest) {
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

func parseWord(eco api.Ecosystem, raw string) Package {
	p := Parse(eco, raw)
	if strings.ContainsAny(raw, "$`") {
		p.Unclear, p.Local = inVariable, false
	}
	return p
}

func (r *reader) arguments(t tool, args []string, sub string, runs, create bool) {
	var (
		out                                  []Package
		foreign, another, named, own, member bool
		tag, from                            string
		words                                []string // of Composer, where the version may be the next one
		dir                                  = r.dir
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, value, joined := strings.Cut(arg, "=")
		if !strings.HasPrefix(arg, "-") {
			switch {
			case t.eco == api.EcoComposer:
				words = append(words, arg)
				continue
			case sub == "update":
				continue
			case runs && named: // the program's own argument
			case create:
				out = append(out, parseWord(t.eco, creator(arg)))
			case !runs || !installed(dir, arg):
				out = append(out, parseWord(t.eco, arg))
			}
			if name := parseWord(t.eco, arg).Name; runs && !create && name != "" {
				if _, manager := tools[program(name)]; manager { // npx pnpm@9 add foo
					r.started(append([]string{name}, args[i+1:]...), dir, foreign, 1)
				}
			}
			if named = true; runs {
				break
			}
			continue
		}
		if len(arg) == 3 && t.clusters && hasFlag(t.valued, "-"+arg[2:]) { // -dG test
			flag = "-" + arg[2:]
		}
		names := hasFlag(t.packages, flag) && (runs || t.eco != api.EcoNPM)
		takes := hasFlag(t.valued, flag) || hasFlag(t.elsewhere, flag) || names
		if takes && !joined && i+1 < len(args) {
			i++
			value = args[i]
		}
		foreign = foreign || hasFlag(t.elsewhere, flag)
		own = own || hasFlag(t.local, flag)
		member = member || flag == "--package" || strings.HasPrefix(flag, "-p") // of a workspace
		if flag == "--git" && t.eco == api.EcoCargo {
			from = value
		}
		if hasFlag(t.exact, flag) {
			tag = strings.TrimPrefix(value, "=")
		}
		another = another || hasFlag(t.newer, flag)
		dir = t.follow(r.dir, dir, flag, value, joined)
		if flag == "--tag" && t.eco == api.EcoNPM {
			tag = value
		}
		if names {
			for p := range strings.SplitSeq(value, ",") {
				out = append(out, parseWord(t.eco, p))
			}
			named = named || flag != "--with" && flag != "-w" // what runs is a program of that package
		}
	}
	switch {
	case t.eco == api.EcoComposer:
		out = append(out, composerArguments(words, sub)...)
	case t.eco == api.EcoCargo && sub == "update":
		out = cargoPrecise(args)
	case own:
		return
	case from != "" && len(out) == 0:
		out = []Package{{Ecosystem: t.eco, Raw: from}}
	}
	for i, p := range out {
		out[i].Dir = dir
		switch {
		case p.Local:
		case foreign:
			out[i].Unclear = otherIndex
		case t.eco == api.EcoCargo && (sub == "add" || sub == "update") && cargoReplaces(dir) != "":
			out[i].Unclear = "may be another crate of that name: " + cargoReplaces(dir) + " replaces some, or cannot be read"
		case t.eco == api.EcoCargo && sub == "add" && p.Version == "" && member:
			out[i].Unclear = cargoKeeps
		case t.eco == api.EcoCargo && sub == "add" && p.Exact() && !strings.Contains(p.Raw, "@="):
			out[i].Unclear = cargoAdds
		case p.Unclear != "" || p.Exact():
		case another:
			out[i].Unclear = preRelease
		case p.Version == "" && !runs && slices.Contains(t.ranged, sub) && mayBeOlder(t.eco, dir, p.Name) != "":
			out[i].Unclear = mayBeOlder(t.eco, dir, p.Name)
		case p.Version == "":
			if out[i].Version = tag; tag != "" && t.eco == api.EcoCargo && !out[i].Exact() {
				out[i].Unclear = aRange
			}
		}
	}
	r.found = append(r.found, out...)
}

// creator is the package that npm create NAME runs.
func creator(raw string) string {
	name, version := raw, ""
	if i := strings.LastIndex(raw, "@"); i > 0 {
		name, version = raw[:i], raw[i:]
	}
	scope, base, scoped := strings.Cut(name, "/")
	switch {
	case strings.HasPrefix(name, "@") && !scoped:
		return name + "/create" + version
	case strings.HasPrefix(name, "@"):
		return scope + "/create-" + base + version
	case scoped:
		return raw // a repository
	}
	return "create-" + name + version
}

// installed: npx runs what the project has already.
func installed(dir, name string) bool {
	if filepath.Base(name) != name {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "node_modules", ".bin", name))
	return err == nil
}

// declared are the packages the package.json in dir names.
func declared(dir string) map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(filepath.Join(dir, "package.json"))
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	var file struct {
		A map[string]any `json:"dependencies"`
		B map[string]any `json:"devDependencies"`
		C map[string]any `json:"optionalDependencies"`
		D map[string]any `json:"peerDependencies"`
	}
	if json.NewDecoder(io.LimitReader(f, 4<<20)).Decode(&file) != nil {
		return out
	}
	for _, m := range []map[string]any{file.A, file.B, file.C, file.D} {
		for name := range m {
			out[name] = true
		}
	}
	return out
}

func isVariable(s string) bool {
	for i, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}
