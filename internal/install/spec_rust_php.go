package install

import (
	"regexp"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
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
func composerArguments(words []string, creates bool) []Package {
	if creates { // package, directory, version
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
