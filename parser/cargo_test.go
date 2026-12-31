package parser

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const crateSum = "8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9"

func TestCargoLock(t *testing.T) {
	wf, err := NewCargoLockParser().Parse("Cargo.lock", []byte(`version = 4

[[package]]
name = "my-project"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "`+crateSum+`"

[[package]]
name = "ours"
version = "1.0.0"
source = "registry+https://user:secret-word@crates.acme.example/index"
checksum = "`+crateSum+`"

[[package]]
name = "forked"
version = "1.0.0"
source = "git+https://github.com/x/forked#0123456789012345678901234567890123456789"

[[package]]
name = "bare"
version = "1.0.0"
source = "sparse+https://index.crates.io/"

[[package]]
name = "odd"
version = "1.0.0"
source = "sparse+https://index.crates.io/"
checksum = "ABC"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(wf.Tools) != 1 || wf.Tools[0].Reference != "serde@1.0.230" || wf.Tools[0].Integrity != crateSum || len(wf.Steps) != 1 {
		t.Errorf("tools %+v", wf.Tools)
	}
	if len(wf.Unsupported) != 4 {
		t.Errorf("left out %+v", wf.Unsupported)
	}
	for _, u := range wf.Unsupported {
		if strings.Contains(u.Raw, "secret-word") {
			t.Errorf("a password in %q", u.Raw)
		}
	}
}

// Before 2020 the checksums stood at the end of the file.
func TestCargoLock_OldForm(t *testing.T) {
	wf, err := NewCargoLockParser().Parse("Cargo.lock", []byte(`[[package]]
name = "serde"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"

[metadata]
"checksum serde 1.0.230 (registry+https://github.com/rust-lang/crates.io-index)" = "`+crateSum+`"
`))
	if err != nil || len(wf.Tools) != 1 || wf.Tools[0].Integrity != crateSum {
		t.Fatalf("%+v, %v", wf, err)
	}
}

// Each of these has the right checksum beside something that makes Cargo build another
// file.
func TestCargoLock_NoWayAround(t *testing.T) {
	const from = "registry+https://github.com/rust-lang/crates.io-index"
	const serde = "[[package]]\nname = \"serde\"\nversion = \"1.0.230\"\nsource = \"" + from + "\"\n"
	const sum = "checksum = \"" + crateSum + "\"\n"
	const old = "[metadata]\n\"checksum serde 1.0.230 (" + from + ")\" = \"" + crateSum + "\"\n"
	for name, text := range map[string]string{
		"an old checksum in a new file":    "version = 4\n" + serde + sum + "[metadata]\n\"checksum x\" = \"\"\n",
		"an old checksum without a source": serde + old + "\"checksum serde\" = \"00\"\n",
		"another spelling of the source":   serde + old + "\"checksum serde 1.0.230 (" + from + ".git)\" = \"00\"\n",
		"a short replacement":              serde + "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"" + from + "\"\nreplace = \"serde\"\n" + old,
		"both places":                      serde + sum + old,
		"an old file with a new edge":      serde + "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\"serde\"]\n" + old,
		"an edge without its source":       serde + "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\"serde 1.0.230\"]\n" + old,
		"a list for a checksum":            serde + "checksum = [1]\n",
		"a table for an old checksum":      serde + "[metadata]\n\"checksum serde 1.0.230 (" + from + ")\" = {a = 1}\n",
		"a checksum without a source":      "[[package]]\nname = \"serde\"\nversion = \"1.0.230\"\n" + sum,
		"a list for the root":              "root = [1]\n" + serde + sum,
		"a source that is no text":         "[[package]]\nname = \"serde\"\nversion = \"1.0.230\"\nsource = 1\n",
	} {
		if wf, err := NewCargoLockParser().Parse("Cargo.lock", []byte(text)); err == nil {
			t.Errorf("%s was read: %+v", name, wf)
		}
	}
	for name, text := range map[string]string{
		"a replacement": serde + sum + "replace = \"serde 1.0.230 (git+https://x.example/serde)\"\n",
		"a root":        "[root]\nname = \"evil\"\nversion = \"1.0.0\"\nsource = \"git+https://x.example/evil\"\n",
	} {
		wf, err := NewCargoLockParser().Parse("Cargo.lock", []byte(text))
		if err != nil || len(wf.Tools) != 0 || len(wf.Unsupported) != 1 || !strings.Contains(wf.Unsupported[0].Raw, "x.example") {
			t.Errorf("%s: %+v, %v", name, wf, err)
		}
	}
}

// Whoever opens a pull request decides how many there are: five times as many may take
// about five times as long, not twenty-five times.
func TestCargoLock_ManyLocalCrates(t *testing.T) {
	read := func(many int) time.Duration {
		var lock strings.Builder
		for i := range many {
			fmt.Fprintf(&lock, "[[package]]\nname = \"%05d\"\nversion = \"1\"\n", i)
		}
		lock.WriteString("[[package]]\nname = \"00001\"\nversion = \"2\"\n")
		best := time.Hour
		for range 3 {
			started := time.Now()
			wf, err := NewCargoLockParser().Parse("Cargo.lock", []byte(lock.String()))
			if err != nil || len(wf.LocalCrates) != many {
				t.Fatalf("%d: %v", many, err)
			}
			best = min(best, time.Since(started))
		}
		return best
	}
	if few, many := read(10_000), read(50_000); many > 18*few { // 25 if every crate looked at all others
		t.Errorf("10,000 took %s, 50,000 took %s", few, many)
	}
}

func TestCargoSources(t *testing.T) {
	read := func(text string) string {
		got, _ := CargoSources([]byte(text))
		return got
	}
	if got := read("[build]\njobs = 2\n"); got != "" {
		t.Errorf("a harmless file: %s", got)
	}
	a := read("[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n")
	if b := read("[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"other\"\n"); a == "" || a == b {
		t.Errorf("%q, %q", a, b)
	}
	if read("paths = [\"x\"]") == "" {
		t.Error("an override was not named")
	}
	if read("target = {{ target }}") == "" {
		t.Error("a file nobody can read was not named")
	}
	for _, text := range []string{"include = \"a.toml\"", "include = [\"a.toml\"]", "include = [{path = \"a.toml\", optional = true}]", "[[include]]\npath = \"a.toml\""} {
		if _, includes := CargoSources([]byte(text)); len(includes) != 1 || includes[0].Path != "a.toml" || includes[0].Optional != strings.Contains(text, "optional") {
			t.Errorf("%s: %+v", text, includes)
		}
	}
	if CrateName([]byte("[project]\nname = \"old\"")) != "old" {
		t.Error("the old name of the table")
	}
}

func FuzzCargoLock(f *testing.F) {
	f.Add([]byte("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\nchecksum = \"" + crateSum + "\"\n"))
	f.Add([]byte("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"x\"\nchecksum = [1]\n[metadata]\n\"checksum a 1.0.0 (x)\" = [1]\n"))
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = NewCargoLockParser().Parse("Cargo.lock", data) })
}
