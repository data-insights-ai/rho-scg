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
	// maxTOMLKey is how long a key may be together with its header and the tables
	// it lies in: the library keeps this whole path for every key.
	maxTOMLKey = 256
	// maxTOMLPaths is what the paths of all keys, tables and arrays may cost
	// together, each its length times its parts: the library stores the path again
	// for every part. A real lock file of 700 KB needs less than half of it.
	maxTOMLPaths = 16 << 20
)

// tomlPath is the way to a key: how long it is, and of how many parts.
type tomlPath struct{ length, parts int }

func (p tomlPath) plus(length, parts int) tomlPath {
	return tomlPath{p.length + length, p.parts + parts}
}

// cost is what the library spends on a key at the end of the path, some of it
// however short the path is.
func (p tomlPath) cost() int { return p.parts * (p.length + 32) }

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
	_, err := scanTOML(content, maxTOMLDepth)
	return err
}

// scanTOML also returns how deep the file is nested.
func scanTOML(content []byte, most int) (deepest int, err error) {
	depth, dots := 0, 0
	start := 0             // of the key, if this is one
	header := tomlPath{}   // length of the last header
	path := []tomlPath{{}} // of the keys that lead to each depth
	cost := 0
	spend := func(p tomlPath) error {
		if p.length > maxTOMLKey {
			return errors.New("a key that is too long")
		}
		if cost += p.cost(); cost > maxTOMLPaths {
			return errors.New("too many long keys")
		}
		return nil
	}
	value := false // behind an equals sign, until its line or array ends
	for i := 0; i < len(content); i++ {
		switch c := content[i]; c {
		case '#':
			end := bytes.IndexByte(content[i:], '\n')
			if end < 0 {
				return deepest, nil
			}
			i += end - 1 // the line break is next
		case '"', '\'':
			end := tomlStringEnd(content[i:])
			if end < 0 {
				return deepest, errors.New("a string without a clear end")
			}
			i += end - 1
		case '[', '{':
			dots = 0
			if c == '{' {
				start = i + 1
			}
			depth++
			path = append(path[:depth], path[depth-1])
			if value {
				if err := spend(path[depth]); err != nil { // the library keeps one without keys too
					return deepest, err
				}
			}
			if deepest = max(deepest, depth); depth > most {
				return deepest, errors.New("nested too deeply")
			}
		case ']', '}':
			if !value {
				header = tomlPath{i - start, dots + 1}
				if err := spend(header); err != nil {
					return deepest, err
				}
			}
			depth = max(0, depth-1)
		case '=':
			above := header
			if depth > 0 {
				above = path[depth-1]
			}
			path[depth] = above.plus(i-start, dots+1)
			if err := spend(path[depth]); err != nil {
				return deepest, err
			}
			dots, value = 0, true
		case '\n':
			dots, start, value = 0, i+1, value && depth > 0
		case ',':
			dots, start = 0, i+1
		case '.':
			if dots++; dots >= maxTOMLKeyParts {
				return deepest, errors.New("a key of too many parts")
			}
		}
	}
	return deepest, nil
}

// tomlStringEnd returns the length of the string that s starts with, or -1 if
// it does not end or the library might see another end.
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
			if end < len(s) && s[end] == quote {
				return -1 // an error, but after an escaped quote the library reads on
			}
			return end
		}
	}
	return -1
}
