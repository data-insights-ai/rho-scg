package record

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/data-insights-ai/rho-scg/policy"
)

func TestOpen(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trusted := base64.StdEncoding.EncodeToString(pub)
	want := Record{ID: "rec_1", Organization: "acme", RecordedAt: time.Now().UTC(), Report: Report{Entries: []Entry{{
		Reference: "a@1.0.0", Reasons: []Reason{{Source: SourceOrganization, Reason: policy.Reason{Rule: "recent", AcceptedBy: "Dana"}}},
	}}}}
	signed, err := Sign(want, key, "k")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	got, err := Open(e, trusted)
	if err != nil || got.ID != want.ID || got.Report.Entries[0].Reasons[0].AcceptedBy != "Dana" {
		t.Fatalf("%+v, %v", got, err)
	}

	changed := e
	changed.Payload = append([]byte(nil), e.Payload...)
	changed.Payload[10] ^= 1
	unsigned := e
	unsigned.Signatures = nil
	// A signature over the bare payload is what /v1/sign would give anybody.
	bare := e
	bare.Signatures = []Signature{{Sig: ed25519.Sign(key, e.Payload)}}
	for name, bad := range map[string]Envelope{"changed": changed, "unsigned": unsigned, "bare": bare} {
		if _, err := Open(bad, trusted); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	many := e
	many.Signatures = slices.Repeat(e.Signatures, 5)
	if _, err := Open(many, trusted); err == nil || !strings.Contains(err.Error(), "at most 4") {
		t.Errorf("five signatures: %v", err)
	}
	other := e
	other.PayloadType = "text/plain"
	if _, err := Open(other, trusted); err == nil {
		t.Error("another type was opened")
	}
	if _, err := Open(e, ""); err == nil {
		t.Error("opened without a key")
	}
}
