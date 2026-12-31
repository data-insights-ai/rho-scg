package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/parser"
)

var (
	cargoName     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	cargoExact    = regexp.MustCompile(`^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)
	composerName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$`)
	composerExact = regexp.MustCompile(`^v?\d+(\.\d+){0,3}([-+._]?[0-9A-Za-z][0-9A-Za-z.+-]*)?$`)
	// composerBranch ends the name of a branch, as in 1.x-dev.
	composerBranch = regexp.MustCompile(`(?i)([-.]dev|\.x)$`)
	// phpItself are PHP, its extensions and Composer, which Composer only looks for.
	phpItself = regexp.MustCompile(`(?i)^(php(-64bit|-ipv6|-zts|-debug)?|hhvm|(ext|lib)-[a-z0-9_.-]+|composer(-plugin-api|-runtime-api)?)([:= @].*)?$`)
)

// cargoAdds is why a version after cargo add is not the one that is installed.
const cargoAdds = "is only the lowest version to cargo add, which takes a newer one too; name it with @= or use scg add"

func parseCargo(raw string) Package {
	p := Package{Ecosystem: api.EcoCargo, Raw: raw}
	name, version, _ := strings.Cut(strings.TrimPrefix(raw, "cargo:"), "@")
	p.Name, p.Version = name, strings.TrimPrefix(version, "=")
	switch {
	case !cargoName.MatchString(name):
		p.Unclear = notRegistry
	case p.Version != "" && !p.Exact():
		p.Version, p.Unclear = "", aRange
	}
	return p
}

// parseComposer reads vendor/name with a version after a colon, an equals sign or a
// space, as Composer does, or after an @.
func parseComposer(raw string) Package {
	p := Package{Ecosystem: api.EcoComposer, Raw: raw}
	spec := strings.TrimSpace(strings.TrimPrefix(raw, "composer:"))
	if p.Local = phpItself.MatchString(spec); p.Local {
		p.Unclear = notRegistry
		return p
	}
	name, version := spec, ""
	if i := strings.IndexAny(spec, ":= @"); i >= 0 {
		name, version = spec[:i], strings.TrimSpace(spec[i+1:])
	}
	p.Name, p.Version = strings.ToLower(name), strings.TrimPrefix(strings.TrimLeft(version, "="), " ")
	switch {
	case !composerName.MatchString(p.Name):
		p.Unclear = notRegistry
	case p.Version != "" && !p.Exact():
		p.Version, p.Unclear = "", aRange
	}
	return p
}

// composerArguments are the packages among the words after composer require, which
// may have their version as the next word, or after create-project.
func composerArguments(words []string, sub string) []Package {
	switch sub {
	case "update", "global update": // only one with a version is anything new
		words = slices.DeleteFunc(words, func(w string) bool { return !strings.ContainsAny(w, ":= ") })
	case "create-project": // package, directory, version
		if len(words) > 2 {
			words = []string{words[0] + ":" + words[2]}
		}
		words = words[:min(1, len(words))]
	}
	var out []Package
	for i := 0; i < len(words); i++ {
		word := words[i]
		if i+1 < len(words) && !strings.ContainsAny(word, ":= ") && !strings.Contains(words[i+1], "/") && !phpItself.MatchString(words[i+1]) {
			i++
			word += ":" + words[i]
		}
		out = append(out, parseWord(api.EcoComposer, word))
	}
	return out
}

// composerCommand writes the command among rest in full: Composer takes any beginning
// that is clear, also after global.
func composerCommand(rest []string) []string {
	rest = slices.Clone(rest)
	for i := 0; i < len(rest); i++ {
		word := strings.ToLower(rest[i])
		switch {
		case strings.HasPrefix(word, "-"):
			if hasFlag(tools["composer"].valued, rest[i]) {
				i++
			}
			continue
		case word == "":
			return rest
		case strings.HasPrefix("global", word):
			rest[i] = "global"
			continue
		case word == "r" || len(word) > 2 && strings.HasPrefix("require", word):
			rest[i] = "require"
		case word == "u" || strings.HasPrefix("update", word) || strings.HasPrefix("upgrade", word):
			rest[i] = "update"
		case len(word) > 1 && strings.HasPrefix("create-project", word):
			rest[i] = "create-project"
		}
		return rest
	}
	return rest
}

// cargoPrecise reads cargo update NAME --precise VERSION, which locks that version.
func cargoPrecise(args []string) []Package {
	var names []string
	precise := ""
	for i := 0; i < len(args); i++ {
		flag, value, joined := strings.Cut(args[i], "=")
		if !strings.HasPrefix(flag, "-") {
			names = append(names, args[i])
			continue
		}
		if !joined && i+1 < len(args) && (flag == "--precise" || hasFlag(tools["cargo"].valued, flag)) {
			i++
			value = args[i]
		}
		switch flag {
		case "--precise":
			precise = value
		case "-p", "--package":
			names = append(names, value)
		default:
			if name, ok := strings.CutPrefix(flag, "-p"); ok {
				names = append(names, name)
			}
		}
	}
	if precise == "" {
		return nil
	}
	out := make([]Package, 0, len(names))
	for _, n := range names {
		name, _, _ := strings.Cut(n, "@")
		out = append(out, parseWord(api.EcoCargo, name+"@="+precise))
	}
	return out
}

// mayBeOlder says why a program may take an older version of a package than the
// newest, from what the project in dir says; empty if nothing does.
func mayBeOlder(eco api.Ecosystem, dir, name string) string {
	switch eco {
	case api.EcoNPM:
		if declared(dir)[name] {
			return keepsRange
		}
	case api.EcoCargo:
		for _, d := range above(dir) {
			data, err := os.ReadFile(filepath.Join(d, "Cargo.toml"))
			if err != nil {
				continue
			}
			m := parser.ReadCargoManifest(data)
			if m.RustVersion || m.Dependencies[name] || m.Dependencies[strings.ReplaceAll(name, "-", "_")] || m.Dependencies[strings.ReplaceAll(name, "_", "-")] {
				return cargoKeeps
			}
		}
	case api.EcoComposer:
		data, err := os.ReadFile(filepath.Join(dir, "composer.json"))
		if err != nil {
			return ""
		}
		var file struct {
			Stability string `json:"minimum-stability"`
			Config    struct {
				Platform any `json:"platform"`
			} `json:"config"`
		}
		if json.Unmarshal(data, &file) != nil || file.Stability != "" && !strings.EqualFold(file.Stability, "stable") || file.Config.Platform != nil {
			return composerKeeps
		}
	}
	return ""
}

const (
	cargoKeeps    = "may be an older version than the newest: Cargo.toml has the crate already, or names the Rust it is for; name an exact one with @="
	composerKeeps = "may be another version than the newest, because composer.json sets minimum-stability or a platform; name an exact one"
)
