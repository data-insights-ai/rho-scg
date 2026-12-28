package parser

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// PNPMLockParser parses pnpm-lock.yaml files to extract npm dependencies.
//
// pnpm-lock.yaml lists every resolved package (direct and transitive) under a
// "packages:" map keyed by name@version. Registry packages carry a
// resolution.integrity; directory/link/git deps do not and are skipped (they
// can't be verified against the npm registry). Like the npm/PyPI parsers, this
// emits references without hashes — the resolver fills those in.
//
// Supported formats: pnpm v6 ('6.0'/'6.1', keys like "/lodash@4.17.21") and
// pnpm v9 ('9.0', keys like "lodash@4.17.21"). Peer-dependency suffixes in
// parentheses (e.g. "@babel/core@7.24.0(supports-color@8.1.1)") are stripped to
// the base name@version. The pnpm v5 underscore peer format is not supported.
type PNPMLockParser struct{}

// NewPNPMLockParser creates a new pnpm-lock.yaml parser.
func NewPNPMLockParser() *PNPMLockParser { return &PNPMLockParser{} }

// Supports reports whether this parser handles the given file path.
func (p *PNPMLockParser) Supports(path string) bool {
	return filepath.Base(path) == "pnpm-lock.yaml"
}

// Parse extracts npm package references from a pnpm-lock.yaml file.
func (p *PNPMLockParser) Parse(path string, content []byte) (*WorkflowFile, error) {
	if err := checkYAML(content); err != nil {
		return nil, fmt.Errorf("parse pnpm lockfile %s: %w", path, err)
	}
	wf := &WorkflowFile{Path: path, Type: "npm"}
	c := &npmCollector{wf: wf, seen: map[string]bool{}}
	// pnpm may write a document for its own configuration before the project's.
	for documents := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document yaml.Node
		err := documents.Decode(&document)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse pnpm lockfile %s: %w", path, err)
		}
		packages, err := pnpmPackages(&document)
		if err != nil {
			return nil, fmt.Errorf("parse pnpm lockfile %s: %w", path, err)
		}
		for key, resolution := range packages {
			name, version, ok := splitPNPMKey(key)
			integrity, _ := resolution["integrity"].(string)
			tarball, _ := resolution["tarball"].(string)
			// Any other key, such as "repo" or "directory", takes it from
			// elsewhere, whatever the integrity says.
			fromRegistry := !slices.ContainsFunc(slices.Collect(maps.Keys(resolution)), func(k string) bool {
				return k != "integrity" && k != "tarball"
			})
			if !ok || integrity == "" || !fromRegistry {
				address := tarball
				if directory, _ := resolution["directory"].(string); len(resolution) == 2 && resolution["type"] == "directory" {
					address = "file:" + directory
				}
				c.unsupported(strings.TrimSpace(key+" "+sourceAddress(resolution)), version, address, reasonNotNPM)
				continue
			}
			c.add(name, version, tarball, integrity, false)
		}
	}
	tools := c.tools

	wf.sortUnsupported()
	if len(tools) == 0 {
		return wf, nil
	}

	sort.Slice(tools, func(i, j int) bool { return tools[i].Reference < tools[j].Reference })
	for i := range tools {
		tools[i].StepName = "dependencies"
		tools[i].JobName = "npm-install"
	}
	wf.Tools = tools
	wf.Steps = []StepDef{{Name: "dependencies", Job: "npm-install", Order: 0}}
	return wf, nil
}

// splitPNPMKey turns a pnpm package key into name and version:
//   - strips the v6 leading slash ("/lodash@4.17.21" -> "lodash@4.17.21")
//   - drops peer-dependency suffixes ("react@18(x@1)" -> "react@18")
//   - handles scoped packages ("@babel/core@7.24.0"); the version's "@" is
//     always the last one, so LastIndexByte separates name from version.
func splitPNPMKey(key string) (name, version string, ok bool) {
	key = strings.TrimPrefix(key, "/")
	if i := strings.IndexByte(key, '('); i >= 0 {
		key = key[:i]
	}
	at := strings.LastIndexByte(key, '@')
	if at <= 0 {
		return "", "", false
	}
	name, version = key[:at], key[at+1:]
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}

// pnpmPackages reads the resolutions under "packages" of a document. The yaml package would compare
// each of their keys with all others, which takes minutes for a large project.
func pnpmPackages(document *yaml.Node) (map[string]map[string]any, error) {
	if document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil, nil
	}
	top, err := yamlMapping(document.Content[0])
	if err != nil {
		return nil, err
	}
	if hasAlias(top["packages"]) {
		return nil, errors.New("packages: an alias, which pnpm does not write")
	}
	nodes, err := yamlMapping(top["packages"])
	if err != nil {
		return nil, fmt.Errorf("packages: %w", err)
	}
	packages := make(map[string]map[string]any, len(nodes))
	for key, node := range nodes {
		entry, err := yamlMapping(node)
		if err != nil {
			return nil, err
		}
		values, err := yamlMapping(entry["resolution"])
		if err != nil {
			return nil, err
		}
		resolution := make(map[string]any, len(values))
		for name, value := range values {
			if resolution[name], err = yamlValue(value); err != nil {
				return nil, err
			}
		}
		packages[key] = resolution
	}
	return packages, nil
}

// yamlText is a value that is no text, as the file writes it.
type yamlText string

// yamlValue returns text as a string and anything else as yamlText.
func yamlValue(node *yaml.Node) (any, error) {
	if node.Kind == yaml.ScalarNode {
		if node.ShortTag() == "!!str" {
			return node.Value, nil
		}
		return yamlText(node.Value), nil
	}
	written, err := yaml.Marshal(node)
	return yamlText(strings.Join(strings.Fields(string(written)), " ")), err
}
