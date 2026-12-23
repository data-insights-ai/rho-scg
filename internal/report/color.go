package report

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// ANSI color codes — only emitted when stdout is a terminal.
var (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
)

func init() {
	if !isTerminal() {
		colorReset = ""
		colorRed = ""
		colorGreen = ""
		colorYellow = ""
		colorCyan = ""
		colorBold = ""
		colorDim = ""
	}
}

func isTerminal() bool {
	return term.IsTerminal(int(os.Stdout.Fd()))
}

// Colored output helpers.

func green(s string) string  { return colorGreen + s + colorReset }
func Red(s string) string    { return colorRed + s + colorReset }
func yellow(s string) string { return colorYellow + s + colorReset }
func cyan(s string) string   { return colorCyan + s + colorReset }
func Bold(s string) string   { return colorBold + s + colorReset }
func Dim(s string) string    { return colorDim + s + colorReset }

func checkMark() string { return green("✓") }
func crossMark() string { return Red("✗") }
func warnMark() string  { return yellow("⚠") }

func Success(w io.Writer, format string, args ...any) {
	Printf(w, "  %s %s\n", checkMark(), fmt.Sprintf(format, args...))
}

func Failure(w io.Writer, format string, args ...any) {
	Printf(w, "  %s %s\n", crossMark(), fmt.Sprintf(format, args...))
}

func Warning(w io.Writer, format string, args ...any) {
	Printf(w, "  %s %s\n", warnMark(), fmt.Sprintf(format, args...))
}

// Output helpers.
//
// Writes to stdout and stderr are deliberately unchecked: there is nowhere to
// report a failed write to the terminal, and a broken pipe (scg check | head)
// is normal, not an error worth surfacing. Routing every such write through
// these helpers documents that choice once, instead of leaving dozens of
// silently-dropped error returns that read like oversights.
func Printf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func Println(w io.Writer, args ...any) {
	_, _ = fmt.Fprintln(w, args...)
}
