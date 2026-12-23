package parser

import (
	"bytes"
	"encoding/json" // as the builder: a repeated key is no error
	"errors"
	"regexp"
	"strings"
	"unicode"
)

// This file cuts a Dockerfile into instructions the way BuildKit does
// (frontend/dockerfile/parser): directives, continued lines, here-documents.

var (
	directivePattern  = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$`)
	heredocPattern    = regexp.MustCompile(`^(\d*)<<(-?)\s*([^<]*)$`)
	dockerfileSpace   = regexp.MustCompile(`[\t\v\f\r ]+`)
	continuationSlash = regexp.MustCompile("([^\\\\])\\\\[ \t]*$|^\\\\[ \t]*$")
	continuationTick  = regexp.MustCompile("([^`])`[ \t]*$|^`[ \t]*$")
)

var utf8BOM = []byte("\ufeff")

// directiveReader reads the "# name=value" lines a Dockerfile may begin with.
type directiveReader struct {
	comment string
	seen    map[string]bool
	done    bool
}

func (d *directiveReader) read(line string) (name, value string, err error) {
	if d.done {
		return "", "", nil
	}
	rest, ok := strings.CutPrefix(line, d.comment)
	m := directivePattern.FindStringSubmatch(strings.TrimLeftFunc(rest, unicode.IsSpace))
	if !ok || m == nil {
		d.done = true
		return "", "", nil
	}
	name = strings.ToLower(m[1])
	if name != "syntax" && name != "escape" && name != "check" {
		d.done = true
		return "", "", nil
	}
	if d.seen[name] {
		return "", "", errors.New("the directive " + name + " is given twice")
	}
	d.seen[name] = true
	return name, m[2], nil
}

// dockerfileSyntax returns the image of the frontend a Dockerfile asks for. It
// runs the whole build. The builder also reads the directive after a "#!" line,
// behind "//" and from a JSON document.
func dockerfileSyntax(content []byte) string {
	content = bytes.TrimPrefix(content, utf8BOM)
	if bytes.HasPrefix(content, []byte("#!")) {
		_, content, _ = bytes.Cut(content, []byte("\n"))
	}
	for _, comment := range []string{"#", "//"} {
		d := directiveReader{comment: comment, seen: map[string]bool{}}
		for line := range strings.SplitSeq(string(content), "\n") {
			name, value, err := d.read(strings.TrimSuffix(line, "\r"))
			if err != nil || d.done {
				break
			}
			if name == "syntax" {
				value, _, _ = strings.Cut(value, " ")
				return value
			}
		}
	}
	var document map[string]any // whose keys are exact, unlike a struct's
	if json.Unmarshal(content, &document) != nil {
		return ""
	}
	syntax, _ := document["syntax"].(string)
	return syntax
}

// dockerfileInstructions returns the instructions as single lines, without the
// text of their here-documents, and the escape character in force.
func dockerfileInstructions(content []byte) (instructions []string, escape rune, err error) {
	lines := strings.SplitAfter(string(bytes.TrimPrefix(content, utf8BOM)), "\n")
	directives := directiveReader{comment: "#", seen: map[string]bool{}}
	escape, continuation := '\\', continuationSlash
	next := func(first bool) (line string, comment bool, err error) {
		line, lines = strings.TrimRight(lines[0], "\r\n"), lines[1:]
		trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
		if first {
			line = trimmed
		}
		name, value, err := directives.read(line)
		if err != nil {
			return "", false, err
		}
		if name == "escape" {
			switch value {
			case "`":
				escape, continuation = '`', continuationTick
			case `\`:
				escape, continuation = '\\', continuationSlash
			default:
				return "", false, errors.New("the escape directive is neither ` nor \\")
			}
		}
		return line, strings.HasPrefix(trimmed, "#"), nil
	}

	for len(lines) > 0 {
		line, comment, err := next(true)
		if err != nil {
			return nil, 0, err
		}
		if comment || line == "" {
			continue
		}
		var whole strings.Builder
		for {
			continued := continuation.MatchString(line)
			if continued {
				line = continuation.ReplaceAllString(line, "$1")
			}
			whole.WriteString(line)
			if !continued {
				break
			}
			for { // comments and empty lines do not end an instruction
				if len(lines) == 0 {
					line = ""
					break
				}
				if line, comment, err = next(false); err != nil {
					return nil, 0, err
				}
				if !comment && strings.TrimSpace(line) != "" {
					break
				}
			}
			if line == "" {
				break
			}
		}
		instruction := whole.String()
		if strings.TrimSpace(instruction) == "" {
			continue
		}
		instructions = append(instructions, instruction)

		if !takesHeredoc(instruction) {
			continue
		}
		ends, err := heredocEnds(instruction)
		if err != nil {
			return nil, 0, err
		}
		for _, end := range ends {
			for found := false; !found; {
				if len(lines) == 0 {
					return nil, 0, errors.New("the here-document " + end.name + " has no end")
				}
				text := strings.TrimRight(lines[0], "\r\n")
				lines = lines[1:]
				if end.tabs {
					text = strings.TrimLeft(text, "\t")
				}
				found = text == end.name
			}
		}
	}
	return instructions, escape, nil
}

func takesHeredoc(instruction string) bool {
	if !strings.Contains(instruction, "<<") {
		return false
	}
	name, rest := cutInstruction(instruction)
	if name == "ONBUILD" {
		name, _ = cutInstruction(rest)
	}
	return name == "RUN" || name == "COPY" || name == "ADD"
}

// cutInstruction splits off the upper-case name of an instruction.
func cutInstruction(line string) (name, rest string) {
	parts := dockerfileSpace.Split(strings.TrimSpace(line), 2)
	if len(parts) == 2 {
		rest = parts[1]
	}
	return strings.ToUpper(parts[0]), rest
}

type heredocEnd struct {
	name string
	tabs bool // tabs before it are ignored
}

// heredocEnds lists the lines that end the here-documents of an instruction.
func heredocEnds(instruction string) ([]heredocEnd, error) {
	lex := dockerLex{in: instruction, escape: '\\', rawQuotes: true}
	_, words, err := lex.process(lexEnd, true, false)
	if errors.Is(err, errDockerDepth) {
		return nil, err // the builder may see here-documents in it
	}
	var ends []heredocEnd
	for _, word := range words {
		m := heredocPattern.FindStringSubmatch(word)
		if m == nil || m[3] == "" {
			continue
		}
		lex := dockerLex{in: m[3], escape: '\\'}
		_, names, err := lex.process(lexEnd, false, false)
		if err != nil {
			return nil, errors.New("the here-document " + word + " has no valid name")
		}
		if len(names) == 1 {
			ends = append(ends, heredocEnd{name: names[0], tabs: m[2] == "-"})
		}
	}
	return ends, nil
}

// dockerFlags splits the "--name=value" words off the front of the arguments.
// Quotes and escapes in them are resolved: the builder does so too.
func dockerFlags(args string, escape rune) (flags []string, rest string) {
	for {
		args = strings.TrimLeftFunc(args, unicode.IsSpace)
		if !strings.HasPrefix(args, "--") {
			return flags, args
		}
		var word strings.Builder
		quote, escaped, end := rune(0), false, len(args)
		for i, r := range args {
			switch {
			case escaped:
				word.WriteRune(r)
				escaped = false
			case r == escape:
				escaped = true
			case quote != 0 && r == quote:
				quote = 0
			case quote == 0 && (r == '"' || r == '\''):
				quote = r
			case quote == 0 && unicode.IsSpace(r):
				end = i
			default:
				word.WriteRune(r)
			}
			if end == i {
				break
			}
		}
		args = args[end:]
		if word.String() == "--" {
			return flags, args
		}
		flags = append(flags, word.String())
	}
}

// dockerWords splits arguments at spaces outside quotes, which it keeps.
func dockerWords(args string, escape rune) []string {
	var words []string
	var word strings.Builder
	quote, escaped := rune(0), false
	for _, r := range args {
		if quote == 0 && !escaped && unicode.IsSpace(r) {
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
			continue
		}
		word.WriteRune(r)
		switch {
		case escaped:
			escaped = false
		case r == escape && quote != '\'':
			escaped = true
		case r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote = r
		}
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return words
}
