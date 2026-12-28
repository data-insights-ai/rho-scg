package parser

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These end the process, or keep it busy for minutes, when they reach the library.
func TestTOML_RefusesWhatIsMadeToBeExpensive(t *testing.T) {
	const size = 2 << 20
	for name, content := range map[string]string{
		"open arrays":      "a=" + strings.Repeat("[", size),
		"closed arrays":    "a=" + strings.Repeat("[", size/2) + strings.Repeat("]", size/2),
		"spaced arrays":    "a=" + strings.Repeat("[\n#]\n", size/5),
		"inline tables":    strings.Repeat("a={", size/3),
		"dotted key":       strings.Repeat("a.", 50_000) + "a=1",
		"spaced key":       strings.Repeat("a . ", 50_000) + "a=1",
		"quoted key":       strings.Repeat(`"a".`, 50_000) + "a=1",
		"dotted header":    "[" + strings.Repeat("a.", 50_000) + "a]",
		"dotted in inline": "a={" + strings.Repeat("a.", 50_000) + "a=1}",
		"after strings":    "a=\"\\\"\"\nb='\\'\nc=\"\"\"x\\\"\"\"\"\"\nd=''''x'''''\ne=" + strings.Repeat("[", size),
		"open string":      `a="[`,
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			if _, err := NewPythonLockParser().Parse("uv.lock", []byte(content)); err == nil {
				t.Error("it was read")
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("it took %s", took)
			}
		})
	}
}

// What stands in strings and comments is no structure.
func TestTOML_ReadsStringsAndComments(t *testing.T) {
	many := strings.Repeat("[", 100) + strings.Repeat(".", 100)
	content := "# " + many + "\nversion = 1\n[[package]]\nname = \"anyio\" # " + many + "\nversion = \"4.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n" +
		"[package.metadata]\na = \"" + many + "\\\"" + many + "\"\nb = '" + many + "\\'\nc = \"\"\"\n" + many + "\"\"\"\"\"\nd = '''\n" + many + "''''\n"
	wf, err := NewPythonLockParser().Parse("uv.lock", []byte(content))
	if err != nil || len(wf.Tools) != 1 {
		t.Fatalf("%v %+v", err, wf)
	}
}

// What is allowed stays affordable at the size the platform reads.
func TestTOML_WideFilesAreAffordable(t *testing.T) {
	const size = 2 << 20
	var keys strings.Builder
	for i := 0; keys.Len() < size; i++ {
		fmt.Fprintf(&keys, "%sk%d=1\n", strings.Repeat("a.", maxTOMLKeyParts-2), i)
	}
	for name, content := range map[string]string{
		"empty arrays": "a=[" + strings.Repeat("[],", size/3) + "]",
		"empty tables": "a=[" + strings.Repeat("{},", size/3) + "]",
		"table arrays": strings.Repeat("[[a]]\n", size/6),
		"deep arrays":  "a=[" + strings.Repeat(strings.Repeat("[", 7)+strings.Repeat("]", 7)+",", size/15) + "]",
		"dotted keys":  keys.String(),
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			var out map[string]any
			err := decodeTOML([]byte(content), &out)
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			t.Logf("%v: %s, %d MB allocated", err, took.Round(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)>>20)
			if took > 20*time.Second {
				t.Errorf("it took %s", took)
			}
		})
	}
}
