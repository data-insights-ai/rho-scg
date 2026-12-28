package parser

import (
	"bytes"
	"errors"

	"github.com/BurntSushi/toml"
)

const (
	// maxTOMLDepth is how deep arrays and inline tables may be nested. The
	// library calls itself for each level until the process runs out of stack,
	// which nothing can recover from. Lock files have four levels.
	maxTOMLDepth = 8
	// maxTOMLKeyParts is how many parts a dotted key may have: they cost
	// quadratic time, 40 KB of them almost a minute.
	maxTOMLKeyParts = 16
)

// decodeTOML decodes content into out, unless it is made to be expensive.
func decodeTOML(content []byte, out any) error {
	if err := checkTOML(content); err != nil {
		return err
	}
	return toml.Unmarshal(content, out)
}

// checkTOML refuses what is expensive to parse at all. It follows strings and
// comments as the library does; where they could part, the file is not TOML.
func checkTOML(content []byte) error {
	depth, dots := 0, 0
	for i := 0; i < len(content); i++ {
		switch c := content[i]; c {
		case '#':
			end := bytes.IndexByte(content[i:], '\n')
			if end < 0 {
				return nil
			}
			i += end - 1 // the line break is next
		case '"', '\'':
			end := tomlStringEnd(content[i:])
			if end < 0 {
				return errors.New("a string without an end")
			}
			i += end - 1
		case '[', '{':
			dots = 0
			if depth++; depth > maxTOMLDepth {
				return errors.New("nested too deeply")
			}
		case ']', '}':
			depth = max(0, depth-1)
		case '\n', '=', ',':
			dots = 0
		case '.':
			if dots++; dots >= maxTOMLKeyParts {
				return errors.New("a key of too many parts")
			}
		}
	}
	return nil
}

// tomlStringEnd returns the length of the string that s starts with, or -1.
func tomlStringEnd(s []byte) int {
	quote := s[0]
	triple := []byte{quote, quote, quote}
	if !bytes.HasPrefix(s, triple) {
		for i := 1; i < len(s) && s[i] != '\n'; i++ {
			switch {
			case s[i] == quote:
				return i + 1
			case s[i] == '\\' && quote == '"':
				i++
			}
		}
		return -1
	}
	for i := 3; i < len(s); i++ {
		switch {
		case s[i] == '\\' && quote == '"':
			i++
		case bytes.HasPrefix(s[i:], triple):
			// Up to two quotes before the closing ones belong to the string.
			end := i + 3
			for n := 0; n < 2 && end < len(s) && s[end] == quote; n++ {
				end++
			}
			return end
		}
	}
	return -1
}
