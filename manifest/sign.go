package manifest

import (
	"encoding/json"
	"fmt"
)

// Verifier verifies lockfile signatures.
type Verifier interface {
	Verify(data []byte, sig *Signature) error
}

// CanonicalJSON produces the deterministic bytes that a lockfile signature
// covers: the whole document with the signature block removed.
//
// This is the ONLY place that produces bytes for signing or verification.
// It is exported because the signing path in cmd/scg had grown its own inline
// copy of this logic — a duplicate that happened to agree today and would have
// silently invalidated every platform-signed lockfile in the field the first
// time a field was added or reordered here.
//
// json.Marshal serialises struct fields in declaration order, which is stable
// for a given build. Round-tripping through the struct is safe because
// ReadLockfile rejects unknown fields, so nothing can be present in the file
// that this form would drop.
func CanonicalJSON(lf *Lockfile) ([]byte, error) {
	stripped := *lf
	stripped.Signature = nil
	return json.Marshal(stripped)
}

// VerifyLockfile verifies a lockfile's signature.
func VerifyLockfile(lf *Lockfile, verifier Verifier) error {
	if lf.Signature == nil {
		return fmt.Errorf("lockfile is not signed")
	}

	data, err := CanonicalJSON(lf)
	if err != nil {
		return fmt.Errorf("marshal lockfile for verification: %w", err)
	}

	return verifier.Verify(data, lf.Signature)
}
