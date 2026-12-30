// Package checks tests the repository itself.
package checks

import (
	"bytes"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// mayImport is the direction of the packages: what each may import of this
// module, tests aside. A new package is entered here first.
var mayImport = map[string][]string{
	"api":                {},
	"manifest":           {},
	"parser":             {},
	"resolver":           {"api"},
	"internal/checks":    {},
	"internal/config":    {},
	"internal/fault":     {},
	"internal/repo":      {},
	"internal/testutil":  {"api", "manifest", "resolver"},
	"internal/login":     {"internal/config"},
	"internal/lookup":    {"api", "resolver"},
	"internal/platform":  {"api", "internal/config", "resolver"},
	"policy":             {"api", "internal/repo", "parser"},
	"record":             {"policy"},
	"internal/private":   {"api", "internal/fault", "internal/repo", "internal/selection", "manifest", "parser", "policy", "resolver"},
	"internal/install":   {"api", "internal/repo", "parser"},
	"internal/rules":     {"internal/platform", "policy", "record"},
	"internal/advise":    {"api", "internal/install", "internal/platform", "internal/private", "internal/rules", "policy", "parser", "record", "resolver"},
	"internal/mcp":       {},
	"internal/project":   {"internal/fault", "internal/repo", "parser"},
	"internal/scope":     {"api", "internal/fault", "parser"},
	"internal/selection": {"manifest", "parser"},
	"internal/drift":     {"api", "internal/lookup", "manifest", "resolver"},
	"internal/baseline":  {"api", "internal/fault", "internal/lookup", "internal/platform", "internal/private", "internal/repo", "internal/selection", "manifest", "parser", "resolver"},
	"internal/audit":     {"api", "internal/drift", "internal/fault", "internal/platform", "internal/scope", "internal/selection", "manifest", "parser", "resolver"},
	"internal/report": {"api", "internal/advise", "internal/audit", "internal/baseline", "internal/config", "internal/drift", "internal/lookup", "policy", "internal/rules", "internal/scope",
		"internal/selection", "parser", "record", "resolver"},
	"cmd/scg": {"api", "internal/advise", "internal/audit", "internal/baseline", "internal/config", "internal/drift", "internal/fault", "internal/install", "internal/login", "internal/lookup", "internal/mcp",
		"internal/platform", "internal/private", "policy", "internal/project", "internal/repo", "internal/report", "internal/rules", "internal/scope", "internal/selection", "manifest", "parser", "record", "resolver"},
}

func TestPackagesImportOnlyWhatTheyMay(t *testing.T) {
	const module = "github.com/data-insights-ai/rho-scg/"
	cmd := exec.CommandContext(t.Context(), "go", "list", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", module+"...")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		pkg := strings.TrimPrefix(fields[0], module)
		seen[pkg] = true
		allowed, known := mayImport[pkg]
		if !known {
			t.Errorf("%s has no entry in mayImport", pkg)
			continue
		}
		var used []string
		for _, path := range fields[1:] {
			if imported, ours := strings.CutPrefix(path, module); ours {
				used = append(used, imported)
				if !slices.Contains(allowed, imported) {
					t.Errorf("%s must not import %s", pkg, imported)
				}
			}
		}
		for _, imported := range allowed {
			if !slices.Contains(used, imported) {
				t.Errorf("%s no longer imports %s: remove it from mayImport", pkg, imported)
			}
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(mayImport)) {
		if !seen[pkg] {
			t.Errorf("%s in mayImport does not exist", pkg)
		}
	}
}
