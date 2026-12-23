package parser

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// What a small file may cost: the platform parses files anybody uploads.
func TestWorkflowParser_BoundsSecrets(t *testing.T) {
	var b strings.Builder
	b.WriteString("env:\n")
	for i := range 1000 {
		fmt.Fprintf(&b, "  A%d: ${{ secrets.S%d }}\n", i, i)
	}
	b.WriteString("jobs:\n  a:\n    steps:\n" + strings.Repeat("      - run: x\n", 1000))
	if _, err := NewWorkflowParser().Parse("ci.yml", []byte(b.String())); err == nil {
		t.Error("a million uses of secrets were accepted")
	}
}

func TestPipLines(t *testing.T) {
	for in, want := range map[string][]string{
		"a==1\r\nb==1\rc==1\vd==1\fe==1\u2028f==1": {"a==1", "b==1", "c==1", "d==1", "e==1", "f==1"},
		"# note \\\na==1":                          {"a==1"},
		"a==1 \\\n  --hash=x\nb":                   {"a==1   --hash=x", "b"},
		"a==1 # why\n#b==1\n\nc#d":                 {"a==1", "c#d"},
		"\ufeffa==1":                               {"a==1"},
		"a==1\\":                                   {"a==1"},
	} {
		if got, err := pipLines([]byte(in)); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"\xff\xfea\x00", "# coding: utf-7\na==1"} {
		if _, err := pipLines([]byte(in)); err == nil {
			t.Errorf("%q was read", in)
		}
	}
}

func TestPyPIRequirements_Options(t *testing.T) {
	for line, covered := range map[string]bool{
		"--pre":                                             true,
		"--only-binary :all: --pre":                         true,
		"-i https://pypi.org/simple/":                       true,
		"-r requirements-dev.txt":                           true,
		"-r other.txt":                                      false,
		"-r ../requirements.txt":                            false,
		"-rrequirements-dev.txt":                            false,
		"--pre --extra-index-url https://e.example":         false,
		"--extra-index https://e.example/simple":            false,
		"--index-url https://pypi.org.e.example/simple":     false,
		"--index-url http://pypi.org/simple":                false,
		"-e git+https://e.example/x#egg=a":                  false,
		"a @ https://e.example/a==1.0.whl":                  false,
		"https://e.example/a==1.0.whl":                      false,
		"a==${V}":                                           false,
		"a==1.*":                                            false,
		"a==1.0,!=2":                                        false,
		"./a==1.0":                                          false,
		"a[x]==1.0 ; python_version > '3' --hash=sha256:aa": true,
	} {
		wf, err := NewPyPIRequirementsParser().Parse("requirements.txt", []byte(line+"\n"))
		if err != nil || (len(wf.Unsupported) == 0) != covered {
			t.Errorf("%q: %+v, %v", line, wf, err)
		}
	}
}

// The builder's own reading was compared with this one on random files; these
// are the differences that would hide an image.
func TestDockerfileParser_ReadsAsTheBuilder(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"escape":            {"# escape=`\nFROM a:1\nRUN dir C:\\\nFROM b:1\n", "a:1 b:1"},
		"double backslash":  {"FROM a:1\nRUN echo a\\\\\nFROM b:1\n", "a:1 b:1"},
		"quoted heredoc":    {"FROM a:1\nRUN echo \"a <<END\"\nFROM b:1\nRUN <<END\ntrue\nEND\n", "a:1 b:1"},
		"two heredocs":      {"FROM a:1\nCOPY <<A <<-B /x\nFROM x\nA\nFROM y\n\tB\nFROM b:1\n", "a:1 b:1"},
		"comment inside":    {"FROM a:1\nRUN x \\\n# FROM z\n\n y\nFROM b:1\n", "a:1 b:1"},
		"argument":          {"ARG V=\"b:1\"\nFROM ${V}\nFROM ${W:-c:1}\n", "b:1 c:1"},
		"flags":             {"FROM a:1\nCOPY --fr\"om\"=b:1 a b\nRUN --mount=type=bind,\"FROM=c:1\" x\n", "a:1 b:1 c:1"},
		"onbuild":           {"FROM a:1\nONBUILD COPY --from=b:1 a b\n", "a:1 b:1"},
		"stages":            {"FROM a:1 AS X\nFROM x\nCOPY --from=0 a b\nCOPY --from=x a b\nRUN --mount=from=scratch x\n", "a:1"},
		"syntax":            {"#!/x\n# syntax=b:1 more\nFROM a:1\n", "b:1 a:1"},
		"syntax in slashes": {"// syntax=b:1\nFROM a:1\n", "b:1 a:1"},
	} {
		wf, err := NewDockerfileParser().Parse("Dockerfile", []byte(c.in))
		if err != nil || strings.Join(referencesOf(wf), " ") != c.want || len(wf.Unsupported) > 0 {
			t.Errorf("%s: %q, %+v, %v", name, referencesOf(wf), wf, err)
		}
	}
	for _, in := range []string{"FROM a:1\nRUN <<A\n", "# escape=x\nFROM a:1\n", "# escape=`\n# escape=`\nFROM a:1\n"} {
		if _, err := NewDockerfileParser().Parse("Dockerfile", []byte(in)); err == nil {
			t.Errorf("%q was read", in)
		}
	}
}

// Each doubles the value before it: forty lines would ask for a terabyte.
func TestDockerfileParser_BoundsVariables(t *testing.T) {
	in := "ARG A=xxxxxxxxxxxxxxxx\n" + strings.Repeat("ARG A=$A$A\n", 40) + "FROM $A\n" +
		"ENV A=xxxxxxxxxxxxxxxx\n" + strings.Repeat("ENV A=$A$A\n", 40) + "ADD $A /x\n"
	wf, err := NewDockerfileParser().Parse("Dockerfile", []byte(in))
	if err != nil || len(wf.Unsupported) != 2 {
		t.Errorf("%+v, %v", wf, err)
	}
}

func TestDockerfileParser_Add(t *testing.T) {
	wf, err := NewDockerfileParser().Parse("Dockerfile", []byte(`ARG G=https://g.example
FROM a:1 AS b
ARG G
ARG L=dir
ENV E="$L/x" OLD=1
ENV P https://p.example/a b
ADD $E . "$L" /to
ADD --checksum=sha256:aa $G/f /to
ADD git@host.example:o/r.git github.com/o/r $UNKNOWN /to
FROM b
ADD $P $G /to
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://g.example/f", "git@host.example:o/r.git", "github.com/o/r", "$UNKNOWN", "https://p.example/a b", "https://g.example"}
	if got := rawOf(wf); !slices.Equal(got, want) {
		t.Errorf("not covered = %q", got)
	}
}

// What a change brings in must show, whichever way the variable gets its value.
func TestDockerfileParser_AddVariables(t *testing.T) {
	for in, want := range map[string]string{
		"ENV A=x\nONBUILD ENV A=y\nADD $A /to":                   "",
		"ENV A=https://e.example/x\nONBUILD ENV A=y\nADD $A /to": "https://e.example/x",
		"ONBUILD ENV A=https://e.example/x\nONBUILD ADD $A /to":  "https://e.example/x",
		"ONBUILD ENV A=https://e.example/x\nFROM s\nADD $A /to":  "https://e.example/x",
		"ENV A=x\nARG A=https://e.example/x\nADD $A /to":         "https://e.example/x",
		"ADD ${BASE:+https://e.example/x} /to":                   "https://e.example/x",
		"ADD ${BASE:-https://e.example/x} /to":                   "https://e.example/x",
		"ADD ${BASE:-x} /to":                                     "${BASE:-x}" + mark("value", "x"),
		"ENV A=$BASE/x\nADD $A /to":                              "$A" + mark("value", "/x"),
		"ENV A=$BASE/y\nENV B=$A\nADD $B /to":                    "$B" + mark("value", "/y"),
		"ENV A=x\nENV --unset A\nADD $A /to":                     "$A",
		"ENV A=x\nONBUILD ADD $A /to\nENV A=https://e.example/x": "https://e.example/x",
		"ENV A=$BASE\nADD ${A:-https://e.example/x} /to":         "https://e.example/x",
		"ENV A=https://e.example/x\nADD ${A/x/y} /to":            "${A/x/y}https://e.example/x",
		"ARG A\nADD $A /to":                                      "$A",
	} {
		wf, err := NewDockerfileParser().Parse("Dockerfile", []byte("FROM a:1 AS s\n"+in+"\n"))
		if got := strings.Join(rawOf(wf), ", "); err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	wf, err := NewDockerfileParser().Parse("Dockerfile", []byte("ARG V=a:$T\nFROM ${V:-b:1}\n"))
	if err != nil || len(wf.Tools) != 0 || len(wf.Unsupported) != 1 {
		t.Errorf("an unknown argument is not an unset one: %+v, %v", wf, err)
	}
	if _, err := NewDockerfileParser().Parse("Dockerfile", []byte("ENV A=b\nARG A\nONBUILD ENV A=b\nFROM a b c d\nENV A=b\n")); err != nil {
		t.Error(err)
	}
}

func TestWorkflowParser_BoundsAliases(t *testing.T) {
	var env, jobs strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&env, "  A%d: x\n", i)
		fmt.Fprintf(&jobs, "  j%d: {env: *big}\n", i)
	}
	for name, in := range map[string]string{
		"aliases": "env: &big\n" + env.String() + "jobs:\n" + jobs.String(),
		"keys":    "env:\n" + strings.Repeat(env.String(), 4) + "jobs: {}\n",
	} {
		if _, err := NewWorkflowParser().Parse("ci.yml", []byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDockerfileParser_BoundsNesting(t *testing.T) {
	deep := strings.Repeat("${a:-", 50_000)
	if wf, err := NewDockerfileParser().Parse("Dockerfile", []byte("FROM "+deep+"\n")); err != nil || len(wf.Unsupported) != 1 {
		t.Errorf("%v", err)
	}
	if _, err := NewDockerfileParser().Parse("Dockerfile", []byte("FROM a\nRUN <<E "+deep+"\n")); err == nil {
		t.Error("a here-document in doubt was accepted")
	}
}

func TestPyPIFile(t *testing.T) {
	for address, want := range map[string]bool{
		"https://files.pythonhosted.org/a/zope.interface-5.0-cp311-cp311-linux_x86_64.whl": true,
		"https://files.pythonhosted.org/a/zope_interface-5.0.tar.gz":                       true,
		"https://files.pythonhosted.org/a/zope.interface-5.0.zip":                          true,
		"https://files.pythonhosted.org/a/zope-interface-ext-5.0.tar.gz":                   false,
		"https://files.pythonhosted.org/a/zope_interface-5.1-py3-none-any.whl":             false,
		"https://files.pythonhosted.org.evil.example/zope_interface-5.0.tar.gz":            false,
	} {
		if got := pypiFile(address, "zope-interface", "5.0"); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	for _, same := range [][2]string{{"1.0.0-beta1", "1.0.0b1"}, {"1.0", "1.0.0"}, {"2024.01.05", "2024.1.5"}, {"v1.0-1", "1.0.post1"}, {"1.0+cu_118", "1.0+cu.118"}, {"1.0rc", "1.0c0"}} {
		if !sameVersion(same[0], same[1]) {
			t.Errorf("%s and %s are the same version", same[0], same[1])
		}
	}
	for _, other := range [][2]string{{"1.0", "1.1"}, {"1.11.0", "11.1.0"}, {"1.1", "11"}, {"1.0a1", "1.0.post1"}, {"1!1.0", "11.0"}, {"1.0.dev1", "1.0"}, {"x", "x"}} {
		if sameVersion(other[0], other[1]) {
			t.Errorf("%s and %s are different versions", other[0], other[1])
		}
	}
	if !pypiFile("https://files.pythonhosted.org/a/zope_interface-5.0.0.tar.gz", "zope-interface", "5.0") {
		t.Error("versions")
	}
}

// A public endpoint parses what anybody commits.
func TestParse_CostIsBounded(t *testing.T) {
	long := "FROM a\nARG A=https://e.example/" + strings.Repeat("x", 60_000) + "\n"
	stages := "FROM a AS s0\n"
	for i := range maxDockerStages {
		stages += fmt.Sprintf("FROM s%d AS s%d\n", i, i+1)
	}
	for name, content := range map[string]string{
		"values": long + strings.Repeat("ADD $A /\n", 4000), "stages": stages,
		"left out":        "FROM a\nARG A=" + strings.Repeat("x", 300_000) + "\nADD " + strings.Repeat("${A+}", 40_000) + " /\n",
		"one word":        "FROM a\nARG A=" + strings.Repeat("x", 300_000) + "\nADD " + strings.Repeat("${A#}", 40_000) + " /\n",
		"values left out": long + strings.Repeat("ADD ${A#x} /\n", 4000), "one line": long + "ADD" + strings.Repeat(" ${A#x}", 4000) + " /\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewDockerfileParser().Parse("Dockerfile", []byte(content)); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestPNPMLockParser_ReadsManyRefusesAmbiguous(t *testing.T) {
	var lock strings.Builder
	lock.WriteString("packages:\n")
	for i := range 20_000 {
		fmt.Fprintf(&lock, "  p%d@1.0.0:\n    resolution: {integrity: sha512-AA}\n", i)
	}
	wf, err := NewPNPMLockParser().Parse("pnpm-lock.yaml", []byte(lock.String()))
	if err != nil || len(wf.Tools) != 20_000 {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{
		"packages:\n  a@1.0.0: {resolution: {integrity: sha512-A}}\n  a@1.0.0: {resolution: {integrity: sha512-B}}\n",
		"x: &x {a@1.0.0: {resolution: {integrity: sha512-A}}}\npackages:\n  <<: *x\n",
		"packages: {}\npackages: {a@1.0.0: {}}\n",
		"packages: [a]\n",
		"v: &v {tarball: x}\npackages: {a@1.0.0: {resolution: {type: variations, variants: [*v]}}}\n",
		"v: &v {a@1.0.0: {}}\npackages: *v\n",
		"packages: !!null {a@1.0.0: {resolution: {integrity: sha512-A}}}\n",
		"!!null {packages: {a@1.0.0: {resolution: {integrity: sha512-A}}}}\n",
	} {
		if _, err := NewPNPMLockParser().Parse("pnpm-lock.yaml", []byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// The decoder writes an error for each pair of equal keys.
func TestParseWorkflow_RepeatedKeysAreCheap(t *testing.T) {
	const step = "      - uses: a/b@v1\n        with: "
	for name, content := range map[string]string{
		"text":     "jobs:\n  b:\n    steps:\n" + step + "{" + strings.Repeat("a: 1, ", 900) + "}\n",
		"mappings": "jobs:\n  b:\n    steps:\n" + step + "{" + strings.Repeat("? {a: 1} : 1, ", 900) + "}\n",
		"merges":   "x: &e {A: b}\njobs:\n  b:\n    steps:\n" + step + "{" + strings.Repeat("<<: *e, ", 900) + "}\n",
		"aliased":  "x: &w {" + strings.Repeat("a: 1, ", 90) + "}\njobs:\n  b:\n    steps:\n" + strings.Repeat(step+"*w\n", 500),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := NewWorkflowParser().Parse(".github/workflows/a.yml", []byte(content))
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "occurs twice") {
			t.Errorf("%s: %v", name, err)
		}
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 50 {
			t.Errorf("%s: %d MB", name, used)
		}
	}
}

// The parser writes the prefix of a %TAG into each value that uses it.
func TestYAML_TagDirectivesAreRefused(t *testing.T) {
	directive := "%TAG !a! tag:" + strings.Repeat("x", 40_000)
	const jobs = "\n---\njobs: {}\n"
	wide := []byte("\xff\xfe")
	for _, unit := range utf16.Encode([]rune(directive + jobs)) {
		wide = binary.LittleEndian.AppendUint16(wide, unit)
	}
	for name, content := range map[string][]byte{
		"at the start":        []byte(directive + jobs),
		"after a mark":        []byte("\ufeff" + directive + jobs),
		"after a comment":     []byte("# x\n" + directive + jobs),
		"carriage return":     []byte("# x\r" + directive + jobs),
		"next line":           []byte("# x\u0085" + directive + jobs),
		"line separator":      []byte("# x\u2028" + directive + jobs),
		"paragraph separator": []byte("# x\u2029" + directive + jobs),
		"UTF-16":              wide,
	} {
		if _, err := NewWorkflowParser().Parse(".github/workflows/a.yml", content); err == nil {
			t.Errorf("%s: a workflow was accepted", name)
		}
		if _, err := NewPNPMLockParser().Parse("pnpm-lock.yaml", content); err == nil {
			t.Errorf("%s: a lock file was accepted", name)
		}
	}
	windows := "jobs:\n  b:\n    steps:\n    - run: |\n        echo %TAG%\n        %TAG%\n"
	if _, err := NewWorkflowParser().Parse(".github/workflows/a.yml", []byte(windows)); err != nil {
		t.Errorf("a script that uses %%TAG%%: %v", err)
	}
}

// Aliases must not turn a small workflow into a large answer.
func TestParseWorkflow_AliasedTextIsBounded(t *testing.T) {
	long := strings.Repeat("x", 100_000)
	for name, step := range map[string]string{
		"a reference": "- uses: &l " + long + "\n" + strings.Repeat("      - uses: *l\n", 2000),
		"a name":      "- {name: &l " + long + ", uses: a/b@v1}\n" + strings.Repeat("      - {name: *l, uses: a/b@v1}\n", 2000),
	} {
		content := "jobs:\n  j:\n    steps:\n      " + step
		if _, err := NewWorkflowParser().Parse(".github/workflows/a.yml", []byte(content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	job := "jobs:\n  ? " + long + "\n  :\n    steps:\n" + strings.Repeat("      - uses: a/b@v1\n", 2000)
	if _, err := NewWorkflowParser().Parse(".github/workflows/a.yml", []byte(job)); err == nil {
		t.Error("a long job name: accepted")
	}
	steps := "x: &s\n" + strings.Repeat("- uses: a/b@v\n", 1000) + "jobs:\n"
	for i := range 110 {
		steps += fmt.Sprintf("  j%d: {with: [%s], steps: *s}\n", i, strings.Repeat("1,", 120))
	}
	if _, err := NewWorkflowParser().Parse(".github/workflows/a.yml", []byte(steps)); err == nil {
		t.Error("110,000 steps from 42 KB: accepted")
	}
	shared := "x: &e {A: some shared value}\njobs:\n  j:\n    steps:\n" + strings.Repeat("      - {uses: a/b@v1, env: *e}\n", 200)
	if wf, err := NewWorkflowParser().Parse(".github/workflows/a.yml", []byte(shared)); err != nil || len(wf.Tools) != 200 {
		t.Errorf("ordinary aliases: %v", err)
	}
}
