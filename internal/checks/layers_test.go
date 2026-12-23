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
	"resolver":        {},
	"manifest":        {},
	"parser":          {},
	"scoper":          {},
	"platform":        {"internal/config", "resolver"},
	"internal/checks": {},
	"internal/config": {},
	"internal/repo":   {},
	"cmd/scg":         {"internal/config", "internal/repo", "manifest", "parser", "platform", "resolver", "scoper"},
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
