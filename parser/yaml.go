package parser

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"
)

// What decoding a workflow may cost. An alias is decoded anew wherever it is
// used, and the keys of a mapping are compared with each other, so a small file
// could otherwise keep a server busy for minutes.
const (
	maxYAMLNodes = 100_000
	maxYAMLKeys  = 1_000
	// maxAliasedText is how many bytes of text aliases may add to a file.
	maxAliasedText = 1 << 20
)

// tagDirective finds a %TAG at the start of a line, with every line break YAML
// knows. The parser writes its prefix out in each value that uses it, before
// anything can be counted: 200 KB became 1.6 GB.
var tagDirective = regexp.MustCompile("(?:^|[\n\r\u0085\u2028\u2029])\ufeff?%TAG")

// checkYAML refuses what is expensive to parse at all. UTF-16 is refused since
// nothing could be found in it.
func checkYAML(content []byte) error {
	if bytes.HasPrefix(content, []byte("\xff\xfe")) || bytes.HasPrefix(content, []byte("\xfe\xff")) {
		return errors.New("not UTF-8")
	}
	if tagDirective.Match(content) {
		return errors.New("%TAG directives are not read")
	}
	return nil
}

// decodeYAML decodes the first document into out, unless it is made to be
// expensive.
func decodeYAML(content []byte, out any) error {
	if err := checkYAML(content); err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		return err
	}
	if document.Kind == 0 {
		return nil // empty
	}
	budget := yamlBudget{nodes: maxYAMLNodes, text: len(content) + maxAliasedText}
	if err := budget.spend(&document, 0); err != nil {
		return err
	}
	return document.Decode(out)
}

// CheckYAML refuses a file that is expensive to decode, uses anchors, or holds
// more than one document. An empty file passes.
func CheckYAML(content []byte) error {
	if err := checkYAML(content); err != nil {
		return err
	}
	documents := yaml.NewDecoder(bytes.NewReader(content))
	var document yaml.Node
	if err := documents.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if hasAlias(&document) {
		return errors.New("anchors with aliases are not read")
	}
	budget := yamlBudget{nodes: maxYAMLNodes, text: len(content)}
	if err := budget.spend(&document, 0); err != nil {
		return err
	}
	if err := documents.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("there is more than one document in it; only one is read")
	}
	return nil
}

// yamlBudget is what a document may still hold, its aliases written out.
type yamlBudget struct{ nodes, text int }

func (b *yamlBudget) spend(node *yaml.Node, depth int) error {
	b.nodes--
	b.text -= len(node.Value)
	if b.text < 0 {
		return fmt.Errorf("its aliases repeat more than %d bytes of text", maxAliasedText)
	}
	if b.nodes < 0 || depth > 1000 {
		return fmt.Errorf("more than %d values with its aliases, or nested too deeply", maxYAMLNodes)
	}
	if node.Kind == yaml.MappingNode && len(node.Content) > 2*maxYAMLKeys {
		return fmt.Errorf("line %d: more than %d keys", node.Line, maxYAMLKeys)
	}
	if node.Kind == yaml.MappingNode {
		// The decoder refuses a repeated key too, but writes an error for each
		// equal pair first: 5,000 keys took gigabytes. Keys are equal to it
		// when kind and value are, so two mappings as keys always are.
		type key struct {
			kind  yaml.Kind
			value string
		}
		seen := make(map[key]bool, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			k := key{node.Content[i].Kind, node.Content[i].Value}
			if seen[k] {
				return fmt.Errorf("line %d: a key occurs twice", node.Content[i].Line)
			}
			seen[k] = true
		}
	}
	if node.Alias != nil {
		return b.spend(node.Alias, depth+1)
	}
	for _, child := range node.Content {
		if err := b.spend(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// yamlMapping returns the values of a mapping by key, without decoding them. No
// value is an empty mapping; a key that occurs twice or merges another mapping
// is refused, and so is an alias: a few bytes could stand for a large value, and
// a changed value would hide behind its name.
func yamlMapping(node *yaml.Node) (map[string]*yaml.Node, error) {
	if node == nil || node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		return nil, nil
	}
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return nil, fmt.Errorf("line %d: not a mapping", node.Line)
	}
	values := make(map[string]*yaml.Node, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.Tag == "!!merge" {
			return nil, fmt.Errorf("line %d: a key that is no text", key.Line)
		}
		if _, twice := values[key.Value]; twice {
			return nil, fmt.Errorf("line %d: %q occurs twice", key.Line, key.Value)
		}
		values[key.Value] = node.Content[i+1]
	}
	return values, nil
}

func hasAlias(node *yaml.Node) bool {
	return node != nil && (node.Kind == yaml.AliasNode || slices.ContainsFunc(node.Content, hasAlias))
}
