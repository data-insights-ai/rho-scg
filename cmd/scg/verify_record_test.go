package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/record"
)

func TestVerifyRecord(t *testing.T) {
	p := newOrgPlatform(t, "good")
	entry := func(name, status string) record.Entry {
		return record.Entry{Ecosystem: "npm", Reference: name, Digest: "sha512-YWJj", Status: status}
	}
	rec := record.Record{
		ID: "rec_\x1b]0;x\x07", Organization: "ac\x1b[31mme", RecordedAt: time.Now(),
		Report: record.Report{
			Repo: "github.com/acme/app\r\n  forged", Result: record.ResultPassed, CheckedAt: time.Now(),
			Entries:    []record.Entry{entry("same@1", record.StatusVerified), entry("other@1", record.StatusVerified), entry("un\u202eknown@1", "\x1b[2Junchecked")},
			Problems:   []string{"no\x1b[2J policy"},
			NotCovered: []string{"yarn.lock\u009b2J: not read"},
		},
		Confirmations: []record.Confirmation{{Ecosystem: "npm", Reference: "same@1", Digest: "sha512-YWJj"}, {Ecosystem: "npm", Reference: "other@1", Digest: "sha512-eA=="}},
	}
	write := func(key ed25519.PrivateKey) string {
		envelope, err := record.Sign(rec, key, "k")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(envelope)
		p.write(t, "r.json", string(raw))
		return filepath.Join(p.dir, "r.json")
	}
	var out bytes.Buffer
	if err := verifyRecord(write(p.key), &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.ContainsAny(text, "\x1b\x07\r\u009b\u202e") {
		t.Errorf("control characters reach the terminal: %q", text)
	}
	reported, own, ok := strings.Cut(text, "What the platform itself knew")
	if !ok || !strings.Contains(reported, "its own word") || !strings.Contains(reported, "3: 2 verified, 0 changed, 1 not verified") {
		t.Errorf("reported:\n%s", reported)
	}
	for _, want := range []string{"1 of 3 entries", "Another digest (1)", "other@1 (npm): sha512-eA==", "Nothing (1)"} {
		if !strings.Contains(own, want) {
			t.Errorf("%q is missing:\n%s", want, own)
		}
	}

	_, stranger, _ := ed25519.GenerateKey(nil)
	path := write(stranger)
	p.write(t, "text", "hello")
	for name, tt := range map[string]struct {
		args []string
		code int
	}{
		"another signer": {[]string{"verify", path}, ExitFinding},
		"no record":      {[]string{"verify", filepath.Join(p.dir, "text")}, ExitFinding},
		"no file":        {[]string{"verify", filepath.Join(p.dir, "none")}, ExitOperational},
		"no verb":        {[]string{path}, ExitUsage},
		"nothing":        {nil, ExitUsage},
	} {
		if err := runRecord(tt.args); exitCodeFor(err) != tt.code {
			t.Errorf("%s: %v, want exit code %d", name, err, tt.code)
		}
	}
	record.PublicKey = ""
	if err := runRecord([]string{"verify", path}); exitCodeFor(err) != ExitOperational {
		t.Errorf("without a pinned key: %v", err)
	}
}
