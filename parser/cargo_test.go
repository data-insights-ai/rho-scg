package parser

import (
	"strings"
	"testing"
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

func TestCargoLock_TwoChecksums(t *testing.T) {
	const pkg = "[[package]]\nname = \"serde\"\nversion = \"1.0.230\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"" + crateSum +
		"\"\n[metadata]\n\"checksum serde 1.0.230 (registry+https://github.com/rust-lang/crates.io-index)\" = "
	if _, err := NewCargoLockParser().Parse("Cargo.lock", []byte(pkg+"\""+strings.Repeat("0", 64)+"\"\n")); err == nil {
		t.Error("two checksums of one crate were read")
	}
	for _, odd := range []string{"[1]", "{a = 1}", "1"} {
		both := strings.Replace(pkg, "checksum = \""+crateSum+"\"", "checksum = "+odd, 1) + odd + "\n"
		if _, err := NewCargoLockParser().Parse("Cargo.lock", []byte(both)); err == nil {
			t.Errorf("%s was taken for a checksum", odd)
		}
	}
	if wf, err := NewCargoLockParser().Parse("Cargo.lock", []byte(pkg+"\""+crateSum+"\"\n")); err != nil || len(wf.Tools) != 1 {
		t.Errorf("%+v, %v", wf, err)
	}
}

func FuzzCargoLock(f *testing.F) {
	f.Add([]byte("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\nchecksum = \"" + crateSum + "\"\n"))
	f.Add([]byte("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"x\"\nchecksum = [1]\n[metadata]\n\"checksum a 1.0.0 (x)\" = [1]\n"))
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = NewCargoLockParser().Parse("Cargo.lock", data) })
}
