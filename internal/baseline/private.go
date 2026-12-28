package baseline

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/manifest"
)

// The platform signs scg.lock and therefore sees it. The private packages are
// recorded in a file beside it, and scg.lock has only the digest of that file:
// the signature covers them, and their names stay here.

// PrivateFile is where the private packages of the lockfile at path are recorded.
func PrivateFile(path string) string {
	return filepath.Join(filepath.Dir(path), strings.TrimSuffix(filepath.Base(path), ".lock")+".private.lock")
}

const (
	// PrivateType is the pipeline in scg.lock that stands for the file.
	PrivateType   = "private"
	privateReason = "private packages, and with them all that is not covered, are recorded in this file, so that the platform does not see their names"
)

// privateRecord is the content of that file.
type privateRecord struct {
	Version int `json:"version"`
	// Nonce keeps the platform from finding out names by trying them.
	Nonce     string                   `json:"nonce"`
	Pipelines []manifest.PipelineEntry `json:"pipelines"`
}

func (r *privateRecord) digest() (string, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// split takes the private packages out of lf and leaves the digest of their
// record; nil if there are none.
func split(lf *manifest.Lockfile, registries *private.Registries, file string) (*privateRecord, error) {
	r := &privateRecord{Version: 1, Nonce: rand.Text()}
	for i := range lf.Pipelines {
		p := &lf.Pipelines[i]
		own := manifest.PipelineEntry{Path: p.Path, Type: p.Type, Steps: []manifest.StepEntry{}}
		for j := range p.Steps {
			s := &p.Steps[j]
			var public, hidden []manifest.ToolEntry
			for _, t := range s.Tools {
				if registries.Has(t.Ecosystem, t.Reference) {
					hidden = append(hidden, t)
				} else {
					public = append(public, t)
				}
			}
			if len(hidden) > 0 {
				s.Tools = public
				own.Steps = append(own.Steps, manifest.StepEntry{Name: s.Name, Job: s.Job, Order: s.Order, Tools: hidden})
			}
		}
		if registries.HidesUncovered() {
			for _, n := range p.NotCovered {
				if registries.Has(n.Ecosystem, n.Declaration) {
					n.Reason = private.Mark + n.Reason
				}
				own.NotCovered = append(own.NotCovered, n)
			}
			p.NotCovered = nil
		}
		if len(own.Steps) > 0 || len(own.NotCovered) > 0 {
			r.Pipelines = append(r.Pipelines, own)
		}
	}
	if len(r.Pipelines) == 0 {
		return nil, nil
	}
	digest, err := r.digest()
	if err != nil {
		return nil, err
	}
	lf.Pipelines = append(lf.Pipelines, manifest.PipelineEntry{
		Path: filepath.Base(file), Type: PrivateType, Steps: []manifest.StepEntry{},
		NotCovered: []manifest.NotCoveredEntry{{Declaration: digest, Reason: privateReason}},
	})
	return r, nil
}

// join puts the private packages back, if the file has the digest lf states.
func join(lf *manifest.Lockfile, file string) error {
	var wanted []string
	lf.Pipelines = slices.DeleteFunc(lf.Pipelines, func(p manifest.PipelineEntry) bool {
		if p.Type != PrivateType {
			return false
		}
		digest := ""
		if len(p.NotCovered) == 1 {
			digest = p.NotCovered[0].Declaration
		}
		wanted = append(wanted, digest)
		return true
	})
	if len(wanted) == 0 {
		return nil
	}
	r, err := readPrivate(file)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s is missing: it records the private packages and belongs into the repository like the lockfile", file)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if digest, err := r.digest(); err != nil || len(wanted) != 1 || digest != wanted[0] {
		return fmt.Errorf("%s is not the file that was signed; run 'scg update' after a review", file)
	}
	for _, p := range r.Pipelines {
		p.Private = true
		lf.Pipelines = append(lf.Pipelines, p)
	}
	return nil
}

// HasPrivate reports whether there are private packages in the record at path, which
// need not be valid.
func HasPrivate(path string) bool {
	if _, err := os.Stat(PrivateFile(path)); !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	lf, err := manifest.ReadLockfile(path)
	return err == nil && slices.ContainsFunc(lf.Pipelines, func(p manifest.PipelineEntry) bool { return p.Type == PrivateType })
}

func readPrivate(file string) (*privateRecord, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > manifest.MaxLockfileBytes {
		return nil, errors.New("no regular file, or too large")
	}
	f, err := os.Open(file) // #nosec G304 -- beside the lockfile
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(io.LimitReader(f, manifest.MaxLockfileBytes))
	dec.DisallowUnknownFields()
	var r privateRecord
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something follows the record")
	}
	if r.Version != 1 {
		return nil, fmt.Errorf("version is %d; this scg reads version 1", r.Version)
	}
	return &r, nil
}

// Write writes the lockfile, and what it says about private packages beside it.
func (b *Baseline) Write(path string) error {
	if err := manifest.ValidateLockfilePath(path); err != nil {
		return err
	}
	file := PrivateFile(path)
	if b.private == nil {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return manifest.WriteLockfile(path, b.Lockfile)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // as for the lockfile
		return err
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b.private); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".scg.private.*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(out.Bytes())
	if err := errors.Join(err, tmp.Chmod(0o644), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return err
	}
	return manifest.WriteLockfile(path, b.Lockfile)
}
