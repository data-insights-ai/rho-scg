package manifest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

// signLockfile signs as the platform does, with a key of the test.
func signLockfile(t *testing.T, lf *Lockfile, key ed25519.PrivateKey) {
	t.Helper()
	data, err := CanonicalJSON(lf)
	if err != nil {
		t.Fatal(err)
	}
	lf.Signature = &Signature{
		Algorithm: AlgorithmPlatform,
		Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(key, data)),
		PublicKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	}
}

// pinning trusts the key the lockfile carries, so a test reaches the checks
// behind the pin.
func pinning(lf *Lockfile) *PlatformVerifier {
	return &PlatformVerifier{TrustedKeys: []string{lf.Signature.PublicKey}}
}

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestVerifyLockfile(t *testing.T) {
	lf := &Lockfile{Version: CurrentVersion, GeneratedAt: time.Now(), Pipelines: []PipelineEntry{{
		Path: "ci.yml", Type: "github_actions",
		NotCovered: []NotCoveredEntry{{Declaration: "boto3>=1", Reason: "range"}},
	}}}
	signLockfile(t, lf, testKey(t))
	if err := VerifyLockfile(lf, pinning(lf)); err != nil {
		t.Fatalf("verification failed: %v", err)
	}
	// What is not covered is signed like the rest: hiding it is tampering.
	entries := lf.Pipelines[0].NotCovered
	lf.Pipelines[0].NotCovered = nil
	if err := VerifyLockfile(lf, pinning(lf)); err == nil {
		t.Fatal("a removed not_covered entry verified")
	}
	lf.Pipelines[0].NotCovered = entries
	lf.Pipelines[0].Path = "tampered.yml"
	if err := VerifyLockfile(lf, pinning(lf)); err == nil {
		t.Fatal("a tampered lockfile verified")
	}
	if err := VerifyLockfile(&Lockfile{Version: CurrentVersion}, NewPlatformVerifier()); err == nil {
		t.Fatal("an unsigned lockfile verified")
	}
}
