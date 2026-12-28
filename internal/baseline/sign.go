package baseline

import (
	"context"
	"fmt"

	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/manifest"
)

// Read reads a lockfile with its private packages, once Signed has verified it.
// Its content is then no longer the one that was signed.
func Read(path string) (*manifest.Lockfile, error) {
	lf, err := Signed(path)
	if err != nil {
		return nil, err
	}
	if err := join(lf, PrivateFile(path)); err != nil {
		return nil, err
	}
	return lf, nil
}

// Signed reads a lockfile as it was signed, without its private packages, and
// verifies the signature against the key compiled into this binary, not the one
// the file carries: verifying against that proves only that whoever wrote the file
// also signed it, which any attacker can do with a key pair of their own.
func Signed(path string) (*manifest.Lockfile, error) {
	lf, err := manifest.ReadLockfile(path)
	if err != nil {
		return nil, fmt.Errorf("read lockfile: %w", err)
	}
	if lf.Signature == nil {
		return nil, fmt.Errorf("lockfile %s is not signed — run 'scg init' to create a signed lockfile", path)
	}
	if err := manifest.VerifyLockfile(lf, manifest.NewPlatformVerifier()); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	return lf, nil
}

// Signer obtains a signature for canonical lockfile bytes. It is passed
// in so that tests run without a network and without a local fallback signer,
// which once produced unverifiable lockfiles in production.
type Signer interface {
	SignLockfile(ctx context.Context, lf *manifest.Lockfile) error
}

// PlatformSigner signs through the SCG platform.
type PlatformSigner struct{ Client *platform.Client }

func (s PlatformSigner) SignLockfile(ctx context.Context, lf *manifest.Lockfile) error {
	return signByPlatform(ctx, s.Client, lf)
}

// signByPlatform sends the lockfile content to the platform for signing.
//
// The bytes come from manifest.CanonicalJSON, not a local re-implementation.
// This function previously marshalled its own stripped copy, which agreed with
// the canonical form only by coincidence: the first added or reordered field
// would have made every lockfile signed here fail verification everywhere.
func signByPlatform(ctx context.Context, client *platform.Client, lf *manifest.Lockfile) error {
	data, err := manifest.CanonicalJSON(lf)
	if err != nil {
		return fmt.Errorf("marshal for signing: %w", err)
	}

	sig, err := client.Sign(ctx, data)
	if err != nil {
		return err
	}

	// Refuse a signature this build cannot anchor. Storing one would only
	// defer the failure to check, on someone else's machine.
	if sig.Algorithm != manifest.AlgorithmPlatform {
		return fmt.Errorf("platform returned unexpected signature algorithm %q, want %q",
			sig.Algorithm, manifest.AlgorithmPlatform)
	}

	lf.Signature = &manifest.Signature{
		Algorithm: sig.Algorithm,
		Value:     sig.Value,
		PublicKey: sig.PublicKey,
	}
	return nil
}
