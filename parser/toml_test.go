package parser

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

// These end the process, or keep it busy for minutes, when they reach the library.
func TestTOML_RefusesWhatIsMadeToBeExpensive(t *testing.T) {
	t.Parallel()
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
		"six quotes":       `a=["""\"""""",` + strings.Repeat("[", size) + `"`,
		"long header":      "[" + strings.Repeat("a", 1<<20) + "]\n" + strings.Repeat("k=1\n", size/8),
		"long quoted key":  `a={"` + strings.Repeat("a", 1<<20) + `"={}}`,
		"long path":        "[" + strings.Repeat("h", 200) + "]\na={" + strings.Repeat("b", 100) + "=1}",
		"long inner path":  strings.Repeat("a", 90) + "={" + strings.Repeat("b", 90) + "={" + strings.Repeat("c", 90) + "=1}}",
		"path over arrays": strings.Repeat("a", 200) + "=[[{" + strings.Repeat("b", 90) + "=1}]]",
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
	t.Parallel()
	many := strings.Repeat("[", 100) + strings.Repeat(".", 100)
	content := "# " + many + "\nversion = 1\n[[package]]\nname = \"anyio\" # " + many + "\nversion = \"4.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n" +
		"[package.metadata]\na = \"" + many + "\\\"" + many + "\"\nb = '" + many + "\\'\nc = \"\"\"\n" + many + "\"\"\"\"\"\nd = '''\n" + many + "''''\n"
	wf, err := NewPythonLockParser().Parse("uv.lock", []byte(content))
	if err != nil || len(wf.Tools) != 1 {
		t.Fatalf("%v %+v", err, wf)
	}
}

// What is allowed stays affordable; the platform reads four times as much.
func TestTOML_WideFilesAreAffordable(t *testing.T) {
	t.Parallel()
	const size = 512 << 10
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

// Whatever the check lets through, it has seen every level the library reads.
func TestTOML_SeesEveryLevelTheLibraryReads(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2))
	pieces := []string{"\"", "\"\"", "\"\"\"", "'", "''", "'''", "\\", "\\\"", "\\\\", "[", "[", "[[", "]", "]", "{a=", "}", ",", "#", "\n", "x", "1", " "}
	read := 0
	for range 60_000 {
		var b strings.Builder
		b.WriteString("a=[")
		for range random.IntN(14) {
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		b.WriteString("]")
		var out map[string]any
		if toml.Unmarshal([]byte(b.String()), &out) != nil {
			continue
		}
		read++
		if seen, err := scanTOML([]byte(b.String()), 1000); err == nil && seen < nesting(out["a"]) {
			t.Fatalf("%q: saw %d of %d levels", b.String(), seen, nesting(out["a"]))
		}
	}
	if read < 200 {
		t.Fatalf("only %d inputs were TOML", read)
	}
}

func nesting(v any) int {
	deepest := 0
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			deepest = max(deepest, nesting(e))
		}
	case []map[string]any:
		for _, e := range v {
			deepest = max(deepest, nesting(e))
		}
	case map[string]any:
		for _, e := range v {
			deepest = max(deepest, nesting(e))
		}
	default:
		return 0
	}
	return deepest + 1
}

// Every key of these is allowed; 2 MB of them took up to 3.3 GB. Each is cut to
// the longest that is still read.
func TestTOML_BoundsTheWholeFile(t *testing.T) {
	size := 0
	key := func(first string, parts int) string { return first + strings.Repeat(".b", parts-1) }
	fill := func(before string, one func(i int) string, after string) string {
		var b strings.Builder
		b.WriteString(before)
		for i := 0; b.Len() < size-200; i++ {
			b.WriteString(one(i))
		}
		return b.String() + after
	}
	nested := key("a", 16) + "={" + strings.Repeat(key("a", 13)+"={", 6)
	less := key("a", 16) + "={" + strings.Repeat(key("a", 13)+"={", 5)
	for name, content := range map[string]func() string{
		"nested tables": func() string {
			return fill(nested, func(i int) string { return key(fmt.Sprint("k", i), 11) + "=1," }, "z=1"+strings.Repeat("}", 7))
		},
		"short keys inside": func() string {
			return fill(nested, func(i int) string { return fmt.Sprintf("k%d=1,", i) }, "z=1"+strings.Repeat("}", 7))
		},
		"long header": func() string {
			return fill("["+key("a", 16)+"]\n", func(i int) string { return key(fmt.Sprint("k", i), 16) + "=1\n" }, "")
		},
		"many headers": func() string {
			return fill("", func(i int) string { return "[" + key(fmt.Sprint("k", i), 16) + "]\n" }, "")
		},
		"array of tables": func() string { return fill("a=[", func(int) string { return "{" + key("a", 16) + "=1}," }, "]") },
		"empty tables": func() string {
			return fill(less+"x=[", func(int) string { return "{}," }, "]"+strings.Repeat("}", 6))
		},
		"empty arrays": func() string {
			return fill(less+"x=[", func(int) string { return "[]," }, "]"+strings.Repeat("}", 6))
		},
		"few parts": func() string {
			return fill(strings.Repeat(key("a", 4)+"={", 4), func(i int) string { return key(fmt.Sprint("k", i), 4) + "=1," }, "z=1"+strings.Repeat("}", 4))
		},
	} {
		t.Run(name, func(t *testing.T) {
			text := ""
			for size = 600 << 10; ; size = size * 4 / 5 {
				if text = content(); checkTOML([]byte(text)) == nil {
					break
				}
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			var out map[string]any
			err := decodeTOML([]byte(text), &out)
			runtime.ReadMemStats(&after)
			spent := (after.TotalAlloc - before.TotalAlloc) >> 20
			t.Logf("%v: %d KB, %d MB allocated", err, len(text)>>10, spent)
			if err != nil || spent > 400 {
				t.Errorf("%d MB for one file", spent)
			}
		})
	}
}
