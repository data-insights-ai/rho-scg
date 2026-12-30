package parser

import (
	"strings"
	"testing"
)

const (
	goHashA = "h1:AcW1SDZMkb8IpzCdQUaIq2sP4sZ4zw+55h6ynffypl4="
	goHashB = "h1:kuoIxZQy2WRRk1pttg9asf+WVv6tWQuBNVmK8+nqPr0="
)

func TestGoSum(t *testing.T) {
	content := strings.Join([]string{
		"golang.org/x/net v0.30.0 " + goHashA,
		"golang.org/x/net v0.30.0/go.mod " + goHashB,
		"golang.org/x/mod v0.1.0/go.mod " + goHashB, // only looked at
		"",
		"github.com/BurntSushi/toml v1.4.0 " + goHashB + "\r",
		"github.com/BurntSushi/toml v1.4.0 " + goHashB,
		"github.com/docker/docker v27.0.0+incompatible " + goHashA,
		"golang.org/toolchain v0.0.1-go1.22.0.linux-amd64 " + goHashA,
		"gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c " + goHashA,
	}, "\n")
	for _, name := range []string{"go.sum", "go.work.sum", "go.tool.sum"} {
		wf, err := ForFile(name).Parse(name, []byte(content))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, tool := range wf.Tools {
			if tool.Ecosystem != "go_module" {
				t.Errorf("ecosystem %q", tool.Ecosystem)
			}
			got = append(got, tool.Reference+" "+tool.Integrity)
		}
		want := []string{
			"github.com/BurntSushi/toml@v1.4.0 " + goHashB,
			"github.com/docker/docker@v27.0.0+incompatible " + goHashA,
			"golang.org/toolchain@v0.0.1-go1.22.0.linux-amd64 " + goHashA,
			"golang.org/x/net@v0.30.0 " + goHashA,
			"gopkg.in/check.v1@v1.0.0-20201130134442-10cb98267c6c " + goHashA,
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") || len(wf.Unsupported) != 0 {
			t.Errorf("%s: got\n%s\n%v", name, strings.Join(got, "\n"), wf.Unsupported)
		}
	}
	if DeclaresUnread("go.sum") || DeclaresUnread("go.tool.sum") || !DeclaresUnread("go.ci.sum") {
		t.Error("what is read is not unread, and the other way round")
	}
}

// Go refuses the first hash that differs, so each of two reaches the comparison.
func TestGoSum_TwoHashesOfOneVersion(t *testing.T) {
	wf, err := NewGoSumParser().Parse("go.sum", []byte("a.example/b v1.0.0 "+goHashA+"\na.example/b v1.0.0 "+goHashB+"\n"))
	if err != nil || len(wf.Tools) != 2 {
		t.Fatalf("%v, %v", wf, err)
	}
}

func TestGoSum_NothingIsLeftOutSilently(t *testing.T) {
	wf, err := NewGoSumParser().Parse("go.sum", []byte(
		"a.example/b v1.0.0 h2:abc\n../../x v1.0.0 "+goHashA+"\na.example/b?q=1 v1.0.0 "+goHashA+"\na.example/c latest "+goHashA+"\na.example/d v1.0.0 h1:short=\n"))
	if err != nil || len(wf.Tools) != 0 || len(wf.Unsupported) != 5 {
		t.Fatalf("%+v, %v", wf, err)
	}
	if _, err := NewGoSumParser().Parse("go.sum", []byte("<<<<<<< HEAD\n")); err == nil {
		t.Error("a file go refuses was read")
	}
}

func TestOtherDigest(t *testing.T) {
	for _, c := range []struct{ demanded, published, want string }{
		{goHashA, goHashA, ""},
		{goHashB, goHashA, goHashB},
		{"", goHashA, ""},
		{"h1:short=", goHashA, ""},
		{goHashA, "", ""},
		{goHashA, "sha512-YWJj", ""},
		{"sha512-YWJj", "sha512-YWJj", ""},
		{"sha512-YWJj sha512-eHh4", "sha512-YWJj", "sha512-eHh4"},
		{"sha512-eHh4", "sha1-eHh4", ""},
		{crateSum, crateSum, ""},
		{strings.Repeat("0", 64), crateSum, strings.Repeat("0", 64)},
		{commitB, commitA, commitB},
		{"", commitA, ""},
	} {
		if got := OtherDigest(c.demanded, c.published); got != c.want {
			t.Errorf("OtherDigest(%q, %q) = %q, want %q", c.demanded, c.published, got, c.want)
		}
	}
}

func FuzzGoSumParse(f *testing.F) {
	f.Add([]byte("golang.org/x/net v0.30.0 " + goHashA + "\ngolang.org/x/net v0.30.0/go.mod " + goHashB + "\n"))
	f.Add([]byte("a b c\n\r\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewGoSumParser().Parse("go.sum", data)
	})
}
