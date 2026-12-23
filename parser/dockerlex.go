package parser

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file splits Dockerfile text into words the way BuildKit does
// (frontend/dockerfile/shell). Where an image hides behind quotes, escapes or a
// here-document, only the builder's own rules say what is built.

// platformArgs are set by the builder itself, whatever the file says.
var platformArgs = map[string]bool{
	"BUILDPLATFORM": true, "BUILDOS": true, "BUILDOSVERSION": true, "BUILDARCH": true, "BUILDVARIANT": true,
	"TARGETPLATFORM": true, "TARGETOS": true, "TARGETOSVERSION": true, "TARGETARCH": true, "TARGETVARIANT": true,
	"TARGETSTAGE": true,
}

var (
	errDockerWord  = errors.New("not a valid word")
	errDockerDepth = errors.New("variables nested too deeply")
	errDockerCost  = errors.New("the values of variables are too large")
)

const maxDockerDepth = 100

// dockerLex reads one line.
type dockerLex struct {
	in     string
	escape rune
	// rawQuotes and rawEscapes keep quotes and escapes in the result.
	rawQuotes, rawEscapes bool
	// read counts the bytes of values looked at for a modifier.
	read int
	// lookup finds the values to put in; nil keeps variables as written.
	lookup func(name string) (string, bool)
	// open says that a variable without a value here may still have one, from
	// the image a stage is built on.
	open bool
	// depth counts variables inside the defaults of others.
	depth int
	// put counts the bytes put in for variables, which may double at each
	// assignment.
	put int
	// unknown is set when the result depends on a value that is not known.
	unknown bool
}

const lexEnd = rune(-1)

// unknownValue marks a value of which only the rest is known.
const unknownValue = "\x00"

const maxDockerValue = 1 << 16

func (l *dockerLex) peek() rune {
	if l.in == "" {
		return lexEnd
	}
	r, _ := utf8.DecodeRuneInString(l.in)
	return r
}

func (l *dockerLex) next() rune {
	if l.in == "" {
		return lexEnd
	}
	r, n := utf8.DecodeRuneInString(l.in)
	l.in = l.in[n:]
	return r
}

// wordList collects words: whitespace separates them, unless it was quoted.
type wordList struct {
	word  strings.Builder
	words []string
}

func (w *wordList) end() {
	if w.word.Len() > 0 {
		w.words = append(w.words, w.word.String())
		w.word.Reset()
	}
}

func (w *wordList) char(r rune) {
	if unicode.IsSpace(r) {
		w.end()
	} else {
		w.word.WriteRune(r)
	}
}

// process reads up to stop, which it consumes, and returns the text and its
// words. preserve doubles escapes in quoted text, for patterns.
func (l *dockerLex) process(stop rune, rawEscapes, preserve bool) (string, []string, error) {
	if l.depth++; l.depth > maxDockerDepth {
		return "", nil, errDockerDepth
	}
	defer func(was bool) { l.rawEscapes = was; l.depth-- }(l.rawEscapes)
	l.rawEscapes = rawEscapes
	var text strings.Builder
	var words wordList
	for l.in != "" {
		switch r := l.peek(); r {
		case stop:
			l.next()
			words.end()
			return text.String(), words.words, nil
		case '\'', '"':
			s, err := l.quoted(preserve)
			if err != nil {
				return "", nil, err
			}
			text.WriteString(s)
			words.word.WriteString(s)
		case '$':
			s, err := l.dollar()
			if err != nil {
				return "", nil, err
			}
			text.WriteString(s)
			for _, r := range s {
				words.char(r)
			}
		case '<':
			l.next()
			s := "<"
			if l.peek() == '<' {
				l.next()
				rest := strings.TrimLeft(l.in, " \t\r\n") // "<< EOF" is one word
				s = "<<" + l.in[:len(l.in)-len(rest)]
				l.in = rest
			}
			text.WriteString(s)
			words.word.WriteString(s)
		case l.escape:
			l.next()
			if l.rawEscapes {
				text.WriteRune(r)
				words.word.WriteRune(r)
			}
			if l.in == "" {
				break
			}
			r = l.next()
			text.WriteRune(r)
			words.word.WriteRune(r)
		default:
			l.next()
			text.WriteRune(r)
			words.char(r)
		}
	}
	if stop != lexEnd {
		return "", nil, errDockerWord
	}
	words.end()
	return text.String(), words.words, nil
}

func (l *dockerLex) quoted(preserve bool) (string, error) {
	var out strings.Builder
	quote := l.next()
	if l.rawQuotes {
		out.WriteRune(quote)
	}
	for l.in != "" {
		if l.peek() == '$' && quote == '"' {
			s, err := l.dollar()
			if err != nil {
				return "", err
			}
			out.WriteString(s)
			continue
		}
		r := l.next()
		if r == quote {
			if l.rawQuotes {
				out.WriteRune(r)
			}
			return out.String(), nil
		}
		if r == l.escape {
			next := l.peek()
			switch {
			case quote == '\'':
				if preserve {
					out.WriteRune(r)
				}
			case next == lexEnd:
				continue
			case next == '"' || next == '$' || next == l.escape:
				if l.rawEscapes {
					out.WriteRune(r)
				}
				r = l.next()
			case l.rawEscapes && (!l.rawQuotes || preserve):
				out.WriteRune(r)
			}
		}
		out.WriteRune(r)
	}
	return "", errDockerWord
}

// dollar reads a variable: $name, ${name} or ${name} with a modifier.
func (l *dockerLex) dollar() (string, error) {
	if l.put+l.read > maxExpanded {
		return "", errDockerCost // refused by Parse
	}
	l.next()
	if l.peek() != '{' {
		name := l.name()
		if name == "" {
			return "$", nil
		}
		return l.value(name, "$"+name), nil
	}
	l.next()
	switch l.peek() {
	case lexEnd, '{', '}', ':':
		return "", errDockerWord
	}
	name := l.name()
	modifier := string(l.next())
	if modifier == "}" {
		return l.value(name, "${"+name+"}"), nil
	}
	if modifier == "/" {
		if l.peek() == '/' {
			l.next()
		}
		pattern, _, err := l.process('/', true, true)
		if err != nil {
			return "", err
		}
		replacement, _, err := l.process('}', true, false)
		l.unknown = true // not computed here
		text := "${" + name + "/" + pattern + "/" + replacement + "}"
		if err == nil && l.lookup != nil {
			value, _ := l.lookup(name)
			text += l.bounded(value)
		}
		return text, err
	}
	orEmpty := modifier == ":"
	if orEmpty {
		modifier += string(l.next())
	}
	kind := strings.TrimPrefix(modifier, ":")
	pattern := kind == "#" || kind == "%"
	if !strings.Contains("+-?#%", kind) || kind == "" || pattern && orEmpty {
		return "", errDockerWord
	}
	word, _, err := l.process('}', pattern, pattern)
	if err != nil {
		return "", err
	}
	if l.lookup == nil {
		return "${" + name + modifier + word + "}", nil
	}
	value, set := l.lookup(name)
	l.read += len(value)
	if !set && l.open {
		l.unknown = true
	}
	if strings.Contains(value, unknownValue) {
		l.unknown = true
		if kind == "-" { // either may be used
			return l.bounded(value) + word, nil
		}
	}
	set = set && (value != "" || !orEmpty)
	switch {
	case platformArgs[name] || pattern:
		l.unknown = true
	case kind == "-" && !set:
		return word, nil
	case kind == "+" && (set || l.unknown):
		return word, nil
	case kind == "+":
		return "", nil
	case !set:
		l.unknown = true
	}
	return l.bounded(value), nil
}

func (l *dockerLex) bounded(value string) string {
	if l.put += len(value); l.put > maxDockerValue {
		l.unknown = true
		return ""
	}
	if strings.Contains(value, unknownValue) {
		l.unknown = true
		return strings.ReplaceAll(value, unknownValue, "")
	}
	return value
}

func (l *dockerLex) value(name, written string) string {
	if l.lookup == nil {
		return written
	}
	value, set := l.lookup(name)
	if !set || platformArgs[name] {
		l.unknown = true
	}
	return l.bounded(value)
}

func (l *dockerLex) name() string {
	r := l.peek()
	if r == lexEnd {
		return ""
	}
	in, end := l.in, 0
	switch {
	case unicode.IsDigit(r):
		end = len(in) - len(strings.TrimLeftFunc(in, unicode.IsDigit))
	case strings.ContainsRune("@*#?-$!", r):
		end = 1
	default:
		end = len(in) - len(strings.TrimLeftFunc(in, func(r rune) bool {
			return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
		}))
	}
	l.in = in[end:]
	return in[:end]
}
