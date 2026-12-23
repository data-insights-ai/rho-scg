package manifest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// --- Lockfile edge cases ---

// An empty object used to parse into a version-0 lockfile that check would
// then happily "verify" — zero tools, zero drift, exit 0. A lockfile with no
// version is not a lockfile, and a security tool must say so rather than
// report a clean run over nothing.
func TestReadLockfile_EmptyJSON(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "scg.lock")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadLockfile(path); err == nil {
		t.Fatal("an empty JSON object must be rejected, not read as a valid lockfile")
	}
}

func TestReadLockfile_InvalidJSON(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "scg.lock")
	os.WriteFile(path, []byte("{not valid}"), 0o644)

	_, err := ReadLockfile(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestReadLockfile_BinaryContent(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "scg.lock")
	binary := make([]byte, 1024)
	for i := range binary {
		binary[i] = byte(i)
	}
	os.WriteFile(path, binary, 0o644)

	_, err := ReadLockfile(path)
	if err == nil {
		t.Fatal("expected error for binary content")
	}
}

func TestReadLockfile_Truncated(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "scg.lock")
	os.WriteFile(path, []byte(`{"version": 1, "pipelines": [`), 0o644)

	_, err := ReadLockfile(path)
	if err == nil {
		t.Fatal("expected error for truncated JSON")
	}
}

func TestReadLockfile_NullValues(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "scg.lock")
	os.WriteFile(path, []byte(`{"version": 1, "generated_at": null, "pipelines": null}`), 0o644)

	lf, err := ReadLockfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lf.Version != 1 {
		t.Errorf("version = %d", lf.Version)
	}
}

// --- Signature security tests ---

func TestVerify_WrongKey(t *testing.T) {
	_, keyA, _ := ed25519.GenerateKey(rand.Reader)
	_, keyB, _ := ed25519.GenerateKey(rand.Reader)

	lf := &Lockfile{Version: 1, GeneratedAt: time.Now()}
	signLockfile(t, lf, keyA)

	// Replace public key with key B — verification must fail.
	pubB := keyB.Public().(ed25519.PublicKey)
	lf.Signature.PublicKey = base64.StdEncoding.EncodeToString(pubB)

	err := VerifyLockfile(lf, pinning(lf))
	if err == nil {
		t.Fatal("expected verification to fail with wrong key")
	}
}

func TestVerify_AlgorithmConfusion(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	lf := &Lockfile{Version: 1, GeneratedAt: time.Now()}
	signLockfile(t, lf, key)

	lf.Signature.Algorithm = "rsa"

	err := VerifyLockfile(lf, pinning(lf))
	if err == nil {
		t.Fatal("expected error for algorithm confusion")
	}
}

func TestVerify_EmptySignature(t *testing.T) {
	lf := &Lockfile{
		Version: 1,
		Signature: &Signature{
			Algorithm: AlgorithmPlatform,
			Value:     "",
			PublicKey: "",
		},
	}

	err := VerifyLockfile(lf, pinning(lf))
	if err == nil {
		t.Fatal("expected error for empty signature")
	}
}

func TestVerify_MalformedBase64(t *testing.T) {
	lf := &Lockfile{
		Version: 1,
		Signature: &Signature{
			Algorithm: AlgorithmPlatform,
			Value:     "not-valid-base64!!!",
			PublicKey: "also-not-valid!!!",
		},
	}

	err := VerifyLockfile(lf, pinning(lf))
	if err == nil {
		t.Fatal("expected error for malformed base64")
	}
}

func TestVerify_ShortPublicKey(t *testing.T) {
	lf := &Lockfile{
		Version: 1,
		Signature: &Signature{
			Algorithm: AlgorithmPlatform,
			Value:     base64.StdEncoding.EncodeToString([]byte("fake-sig")),
			PublicKey: base64.StdEncoding.EncodeToString([]byte("short")),
		},
	}

	err := VerifyLockfile(lf, pinning(lf))
	if err == nil {
		t.Fatal("expected error for short public key")
	}
}

func TestSign_DeterministicContent(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)

	lf1 := &Lockfile{Version: 1, GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	lf2 := &Lockfile{Version: 1, GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}

	signLockfile(t, lf1, key)
	signLockfile(t, lf2, key)

	if lf1.Signature.Value != lf2.Signature.Value {
		t.Error("expected deterministic signature for same content+key")
	}
}
