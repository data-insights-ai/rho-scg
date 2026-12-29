package install

import (
	"slices"
	"strings"
)

// What split puts between commands, where it matters to the directory.
const subshell, subshellEnd, background, pipe, otherwise = "(", ")", "&", "|", "||"

// split cuts a shell command into its simple commands, each as words without
// their quotes. Redirections, comments and here-documents are left out. What
// $( ) runs is a command of its own. What runs in a shell of its own stands
// between subshell and subshellEnd.
func split(command string) [][]string {
	var (
		out     [][]string
		words   []string
		word    strings.Builder
		started bool
		heredoc []string // the delimiters whose text begins at the next line
	)
	endWord := func() {
		if started {
			words = append(words, word.String())
		}
		word.Reset()
		started = false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			out = append(out, words)
		}
		words = nil
	}
	inner := func(script string) {
		out = append(out, []string{subshell})
		out = append(append(out, split(script)...), []string{subshellEnd})
	}
	s := command
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+1 < len(s) {
				if i++; s[i] != '\n' {
					word.WriteByte(s[i])
					started = true
				}
			}
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				end = len(s) - i - 1
			}
			word.WriteString(s[i+1 : i+1+end])
			started = true
			i += end + 1
		case c == '"':
			started = true
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				} else if strings.HasPrefix(s[i:], "$(") {
					inner(inParentheses(s[i+2:]))
				}
				word.WriteByte(s[i])
			}
		case c == '`':
			script, _, _ := strings.Cut(s[i+1:], "`")
			inner(script)
			word.WriteString("``")
			started = true
			i += len(script) + 1
		case strings.HasPrefix(s[i:], "$("):
			script := inParentheses(s[i+2:])
			inner(script)
			word.WriteString("$()")
			started = true
			i += len(script) + 2
		case c == '#' && !started:
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], "<<") && !strings.HasPrefix(s[i:], "<<<"):
			endWord()
			i += 2
			for i < len(s) && (s[i] == '-' || s[i] == ' ') {
				i++
			}
			start := i
			for i < len(s) && !strings.ContainsRune(" \t\n;|&<>", rune(s[i])) {
				i++
			}
			heredoc = append(heredoc, strings.Trim(s[start:i], `'"\`))
			i--
		case c == '\n':
			endCommand()
			for ; len(heredoc) > 0; heredoc = heredoc[1:] {
				n := hereLength(s[i+1:], heredoc[0])
				last := len(out) - 1
				for last > 0 && slices.Contains([]string{subshellEnd, background, pipe}, out[last][0]) {
					last--
				}
				if last >= 0 && isShell(out[last]) {
					inner(s[i+1 : i+1+n])
				}
				i += n
			}
		case strings.HasPrefix(s[i:], "&&"), c == ';':
			endCommand()
			if c == '&' {
				i++
			}
		case c == '|' || c == '&' && !strings.HasPrefix(s[i:], "&>"):
			endCommand()
			operator := string(c)
			if strings.HasPrefix(s[i:], otherwise) {
				operator = otherwise
				i++
			}
			out = append(out, []string{operator})
		case c == '(' || c == ')':
			endCommand()
			out = append(out, []string{string(c)})
		case c == '>' || c == '<' || c == '&':
			if word.Len() == 1 && word.String()[0] >= '0' && word.String()[0] <= '9' { // 2>
				word.Reset()
				started = false
			}
			endWord()
			for i+1 < len(s) && strings.IndexByte("<>& ", s[i+1]) >= 0 {
				i++
			}
			i += wordLength(s[i+1:])
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		default:
			word.WriteByte(c)
			started = true
		}
	}
	endCommand()
	return out
}

// isShell: a here-document given to a shell is a script.
func isShell(words []string) bool {
	return slices.Contains([]string{"sh", "bash", "zsh", "dash"}, program(words[0]))
}

// wordLength is how much of s belongs to the word at its beginning.
func wordLength(s string) int {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case strings.IndexByte(" \t\n;|&()<>", c) >= 0:
			return i
		}
	}
	return len(s)
}

// inParentheses is s up to the parenthesis that closes it.
func inParentheses(s string) string {
	depth := 1
	for i := range len(s) {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return s[:i]
			}
		}
	}
	return s
}

// hereLength is how much of s is text up to and with the line that ends it.
func hereLength(s, delimiter string) int {
	n := 0
	for line := range strings.Lines(s) {
		n += len(line)
		if strings.TrimSpace(line) == delimiter {
			break
		}
	}
	return n
}
