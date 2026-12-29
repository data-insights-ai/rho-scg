// Package record holds the signed record of a check: what an organization
// reported to have checked, by which policy, and what the platform knew itself.
package record

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/data-insights-ai/rho-scg/policy"
)

// Where a policy came from.
const (
	SourceRepository   = "repository"
	SourceOrganization = "organization"
)

// The results of a check.
const (
	ResultPassed     = "passed"
	ResultFailed     = "failed"     // something changed, or a policy refused it
	ResultIncomplete = "incomplete" // not everything could be checked
)

// The states of an entry.
const (
	StatusVerified  = "verified"  // the digest is the recorded one
	StatusChanged   = "changed"   // the registry answers with another digest
	StatusUnchecked = "unchecked" // nobody could confirm it
)

// Report is what the command line sends to have a check recorded.
type Report struct {
	Repo        string    `json:"repo"`
	Commit      string    `json:"commit,omitempty"`
	ToolVersion string    `json:"tool_version"`
	CheckedAt   time.Time `json:"checked_at"`
	Result      string    `json:"result"`
	// LockfileSHA256 is the hex digest of the lockfile as it lies in the repository.
	LockfileSHA256 string   `json:"lockfile_sha256"`
	Policies       []Policy `json:"policies,omitempty"`
	Entries        []Entry  `json:"entries"`
	// Problems are what kept the check from being complete, in a few short
	// sentences.
	Problems []string `json:"problems,omitempty"`
	// Undeclared are differences between what the project declares and what the
	// lockfile records, in words.
	Undeclared []string `json:"undeclared,omitempty"`
	// NotCovered are declared dependencies that nothing is checked for.
	NotCovered []string `json:"not_covered,omitempty"`
	// Unnamed says in words how many private packages the lists above leave out,
	// and what the check found about them.
	Unnamed []string `json:"unnamed,omitempty"`
}

// Policy names a policy by the digest of its text.
type Policy struct {
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

// Entry is one checked version.
type Entry struct {
	Ecosystem string `json:"ecosystem"`
	Reference string `json:"reference"`
	Digest    string `json:"digest"` // as recorded in the lockfile
	Status    string `json:"status"`
	// Action is the strictest answer of the policies, empty without one.
	Action  policy.Action `json:"action,omitempty"`
	Reasons []Reason      `json:"reasons,omitempty"`
}

// Reason is why a policy answered as it did, and who accepted it.
type Reason struct {
	Source string `json:"source"`
	policy.Reason
}

// Confirmation is what the platform itself knew about an entry.
type Confirmation struct {
	Ecosystem string `json:"ecosystem"`
	Reference string `json:"reference"`
	// Digest is empty if the platform did not know the version.
	Digest      string    `json:"digest,omitempty"`
	ConfirmedAt time.Time `json:"confirmed_at,omitzero"`
	Stale       bool      `json:"stale,omitempty"`
}

// Record is what the platform signs. Report is the word of the organization;
// everything else is the platform's own.
type Record struct {
	ID           string    `json:"id"`
	Organization string    `json:"organization"`
	RecordedAt   time.Time `json:"recorded_at"`
	// RecordedBy names the key the report was sent with, never the key itself.
	RecordedBy    string         `json:"recorded_by"`
	Report        Report         `json:"report"`
	Confirmations []Confirmation `json:"confirmations"`
}

// PayloadType is what an envelope with a record says it holds.
const PayloadType = "application/vnd.scg.check-record.v1+json"

// Envelope is a DSSE envelope: github.com/secure-systems-lab/dsse.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"` // base64 in JSON
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signature of an envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

// PublicKey verifies records, in base64. It is not the key of the lockfiles:
// that one signs whatever anybody sends to /v1/sign, so it proves nothing about
// a record. Set at build time only, like manifest.PlatformPublicKey.
var PublicKey = "fkMYWKPTCIsNWVuPyoFnB+P7ealeGwTTe5qa8AxJ9VQ="

// signedBytes is the pre-authentication encoding of DSSE.
func signedBytes(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

// Sign puts a record into a signed envelope.
func Sign(r Record, key ed25519.PrivateKey, keyID string) (Envelope, error) {
	payload, err := json.Marshal(r)
	if err != nil {
		return Envelope{}, err
	}
	sig := ed25519.Sign(key, signedBytes(PayloadType, payload))
	return Envelope{PayloadType: PayloadType, Payload: payload, Signatures: []Signature{{KeyID: keyID, Sig: sig}}}, nil
}

// maxSignatures leaves room for a change of the key.
const maxSignatures = 4

// ErrSignature reports an envelope without a valid signature of the key.
var ErrSignature = errors.New("the record is not signed by the SCG platform")

// Open returns the record of an envelope signed by the given base64 key.
func Open(e Envelope, publicKey string) (Record, error) {
	key, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return Record{}, errors.New("no valid public key to verify records with")
	}
	if e.PayloadType != PayloadType {
		return Record{}, fmt.Errorf("the envelope holds %q, not a record of a check", e.PayloadType)
	}
	if len(e.Signatures) > maxSignatures {
		return Record{}, fmt.Errorf("the envelope has %d signatures; a record has at most %d", len(e.Signatures), maxSignatures)
	}
	signed := signedBytes(e.PayloadType, e.Payload)
	for _, s := range e.Signatures {
		if ed25519.Verify(key, signed, s.Sig) {
			var r Record
			if err := json.Unmarshal(e.Payload, &r); err != nil {
				return Record{}, fmt.Errorf("read the record: %w", err)
			}
			return r, nil
		}
	}
	return Record{}, ErrSignature
}
