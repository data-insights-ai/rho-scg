package parser

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// What decoding a workflow may cost. An alias is decoded anew wherever it is
// used, and the keys of a mapping are compared with each other, so a small file
// could otherwise keep a server busy for minutes.
const (
	maxYAMLNodes = 500_000
	maxYAMLKeys  = 5_000
)

// decodeYAML decodes the first document into out, unless it is made to be
// expensive.
func decodeYAML(content []byte, out any) error {
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		return err
	}
	if document.Kind == 0 {
		return nil // empty
	}
	budget := maxYAMLNodes
	if err := boundYAML(&document, &budget, 0); err != nil {
		return err
	}
	return document.Decode(out)
}

func boundYAML(node *yaml.Node, budget *int, depth int) error {
	if *budget--; *budget < 0 || depth > 1000 {
		return fmt.Errorf("more than %d values with its aliases, or nested too deeply", maxYAMLNodes)
	}
	if node.Kind == yaml.MappingNode && len(node.Content) > 2*maxYAMLKeys {
		return fmt.Errorf("line %d: more than %d keys", node.Line, maxYAMLKeys)
	}
	if node.Alias != nil {
		return boundYAML(node.Alias, budget, depth+1)
	}
	for _, child := range node.Content {
		if err := boundYAML(child, budget, depth+1); err != nil {
			return err
		}
	}
	return nil
}
