package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/drift"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/lookup"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/repo"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/record"
)

// recording are the flags of a check that wants a record.
type recording struct {
	wanted     bool
	file, repo string
	// private has the report name private packages too.
	private bool
}

func recordingFlags(fs *flag.FlagSet) *recording {
	r := &recording{}
	fs.BoolVar(&r.wanted, "record", false, "have the platform sign a record of this check, whatever its result (needs a key)")
	fs.StringVar(&r.file, "record-file", "", "like --record, and write the signed record to this path")
	fs.BoolVar(&r.private, "record-private", false, "with --record or --record-file: name the private packages in the record too, which sends their names to the platform")
	fs.StringVar(&r.repo, "repo", "", "repository name for the record (default: detected from CI variables or .git/config)")
	return r
}

func (r *recording) asked() bool { return r.wanted || r.file != "" }

// forCheck is what a check may take of the time limit, so that one that ran out
// of time can still be recorded within it.
func (r *recording) forCheck(limit time.Duration) time.Duration {
	if !r.asked() {
		return limit
	}
	return limit - min(limit/4, 30*time.Second)
}

// after records a check that ended with checked. What comes back is never better
// than that: a record that could not be made spoils a check that passed.
func (r *recording) after(ctx context.Context, client *platform.Client, lockfile string, out checkOutcome, checked error) (*report.DocumentRecord, error) {
	made, err := r.make(ctx, client, lockfile, out, checked)
	if err == nil {
		report.RecordMade(os.Stdout, made, r.file)
		return &report.DocumentRecord{ID: made.ID, RecordedAt: made.RecordedAt, File: r.file}, checked
	}
	if checked == nil {
		checked = fault.Operationalf("the check passed, but there is no record of it: %w", err)
	} else {
		report.Failure(os.Stderr, "There is no record of this check: %v", err)
	}
	return &report.DocumentRecord{Error: err.Error()}, checked
}

func (r *recording) make(ctx context.Context, client *platform.Client, lockfile string, out checkOutcome, checked error) (record.Record, error) {
	var none record.Record
	switch {
	case record.PublicKey == "":
		return none, errors.New("this build of scg has no key to verify records with, so it asks for none; use a newer release")
	case !client.IsConfigured():
		return none, errors.New("a record needs the key of an organization: run 'scg login' or set SCG_API_KEY")
	case out.LockfileSHA256 == "":
		return none, errors.New("without a valid lockfile nothing was checked")
	case out.Private == nil:
		return none, errors.New("nothing was checked, and without the policy of the repository nobody knows which names must stay here")
	}
	name, err := repo.Detect(filepath.Dir(lockfile), r.repo)
	if err != nil {
		return none, err
	}
	if r.file != "" {
		// Before anything is sent: a path that cannot be written, and an older
		// record that would be taken for this one.
		if err := os.WriteFile(r.file, nil, 0o600); err != nil {
			return none, err
		}
	}
	sent := reportOf(out, filepath.Dir(lockfile), r.private, checked)
	if len(sent.Entries) == 0 {
		return none, errors.New("every package of the lockfile is private, so the record would name none; --record-private names them")
	}
	sent.Repo, sent.Commit = name, repo.Commit(filepath.Dir(lockfile))
	body, err := json.Marshal(sent)
	if err != nil {
		return none, err
	}
	answer, err := client.Record(ctx, body)
	switch {
	case errors.Is(err, platform.ErrTooLarge):
		return none, fmt.Errorf("the report is too large for the platform (%d entries, %d KB)", len(sent.Entries), len(body)>>10)
	case errors.Is(err, platform.ErrNotFound):
		return none, errors.New("this platform does not make records of checks")
	case err != nil:
		return none, err
	}
	var envelope record.Envelope
	if err := json.Unmarshal(answer.Envelope, &envelope); err != nil {
		return none, fmt.Errorf("read the record: %w", err)
	}
	made, err := record.Open(envelope, record.PublicKey)
	if err != nil {
		return none, err
	}
	if !sameReport(body, made.Report) {
		return none, errors.New("the platform signed something else than this check reported")
	}
	if r.file != "" {
		signed, err := json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return none, err
		}
		if err := os.WriteFile(r.file, append(signed, '\n'), 0o600); err != nil {
			return none, fmt.Errorf("record %s was made but not written: %w", made.ID, err)
		}
	}
	return made, nil
}

// sameReport compares what was signed with what was sent, as JSON reads it.
func sameReport(sent []byte, signed record.Report) bool {
	var asRead record.Report
	if json.Unmarshal(sent, &asRead) != nil {
		return false
	}
	want, err := json.Marshal(asRead)
	if err != nil {
		return false
	}
	got, err := json.Marshal(signed)
	return err == nil && bytes.Equal(want, got)
}

// reportOf says what was found, and of every entry of the lockfile, which lies in
// dir, what is known. Private packages are counted, and named only if nameAll.
func reportOf(out checkOutcome, dir string, nameAll bool, checked error) record.Report {
	unnamed := func(ecosystem, declaration string) bool { return !nameAll && out.Private(ecosystem, declaration) }
	r := record.Report{
		ToolVersion: version, CheckedAt: time.Now().UTC().Truncate(time.Second), Result: out.result(checked),
		LockfileSHA256: out.LockfileSHA256, Policies: out.Policies.Named(), Entries: []record.Entry{},
	}
	unchecked := 0
	hidden := map[string]int{}   // private entries by their status
	seen := map[[3]string]bool{} // a lockfile names a tool once for each step
	for _, e := range out.Entries {
		entry := record.Entry{Ecosystem: e.Ecosystem, Reference: e.Reference, Digest: e.Hash, Status: record.StatusUnchecked}
		switch {
		case e.Verified():
			entry.Status = record.StatusVerified
		case e.Changed():
			entry.Status = record.StatusChanged
		}
		id := [3]string{e.Ecosystem, e.Reference, e.Hash}
		if seen[id] {
			continue
		}
		seen[id] = true
		if unnamed(e.Ecosystem, e.Reference) {
			hidden[entry.Status]++
			continue
		}
		if verdict, ok := out.Verdicts[lookup.Ref{Ecosystem: e.Ecosystem, Reference: e.Reference}]; ok {
			entry.Action, entry.Reasons = verdict.Action, verdict.Reasons
		}
		r.Entries = append(r.Entries, entry)
		if entry.Status == record.StatusUnchecked {
			unchecked++
		}
	}
	n := hidden[record.StatusVerified] + hidden[record.StatusChanged] + hidden[record.StatusUnchecked]
	r.Problems = slices.Clone(out.Problems)
	if unchecked += hidden[record.StatusUnchecked]; unchecked > 0 {
		r.Problems = append(r.Problems, fmt.Sprintf("%d of %d entries of the lockfile could not be confirmed.", unchecked, len(r.Entries)+n))
	}
	if n > 0 {
		r.Unnamed = append(r.Unnamed, fmt.Sprintf("%s not named: %d verified, %d changed, %d not verified.",
			counted(n, "private package of the lockfile is", "private packages of the lockfile are"), hidden[record.StatusVerified], hidden[record.StatusChanged], hidden[record.StatusUnchecked]))
	}
	differences, notCovered := 0, map[lookup.Ref]bool{}
	for _, c := range out.Selection {
		if unnamed(c.Ecosystem, c.Reference) {
			differences++
			continue
		}
		c.Where = within(dir, c.Where)
		text := c.String()
		if c.Reason != "" {
			text += ": " + c.Reason
		}
		r.Undeclared = append(r.Undeclared, text)
	}
	for _, u := range out.NotCovered {
		if unnamed(u.Ecosystem, u.Raw) {
			notCovered[lookup.Ref{Ecosystem: u.Ecosystem, Reference: u.Raw}] = true
			continue
		}
		r.NotCovered = append(r.NotCovered, within(dir, u.Raw)+": "+u.Reason)
	}
	if differences > 0 {
		r.Unnamed = append(r.Unnamed, counted(differences, "difference between project and lockfile concerns a private package", "differences between project and lockfile concern private packages")+", not named here.")
	}
	if n := len(notCovered); n > 0 {
		r.Unnamed = append(r.Unnamed, counted(n, "private package that is not covered is", "private packages that are not covered are")+" not named.")
	}
	return r
}

func counted(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

// within names a file as seen from dir: where the project lies on somebody's
// machine is nobody's business.
func within(dir, path string) string {
	if !filepath.IsAbs(path) {
		return path
	}
	if abs, err := filepath.Abs(dir); err == nil {
		if rel, err := filepath.Rel(abs, path); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.Base(path)
}

// found: the check found something, whatever else it could not do.
func (out checkOutcome) found() bool {
	return len(out.Results)+len(out.Selection)+len(out.Refused) > 0
}

func (out checkOutcome) result(checked error) string {
	switch {
	case out.found():
		return record.ResultFailed
	case checked != nil:
		return record.ResultIncomplete
	}
	return record.ResultPassed
}

// versions counts what the notices are about: two policies may refuse the same.
func versions(notices []drift.Notice) int {
	seen := map[lookup.Ref]bool{}
	for _, n := range notices {
		seen[lookup.Ref{Ecosystem: n.Ecosystem, Reference: n.Reference}] = true
	}
	return len(seen)
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// maxRecordFile is far more than a record of the largest report takes.
const maxRecordFile = 32 << 20

// runRecord verifies a record without asking anybody.
func runRecord(args []string) error {
	fs := newFlags("record")
	words, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(words) != 2 || words[0] != "verify" {
		return fault.Usagef("use it as: scg record verify FILE")
	}
	return verifyRecord(words[1], os.Stdout)
}

func verifyRecord(path string, w io.Writer) error {
	if record.PublicKey == "" {
		return fault.Operationalf("this build of scg has no key to verify records with; use a newer release")
	}
	f, err := os.Open(path)
	if err != nil {
		return fault.Operationalf("%w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordFile+1))
	if err = cmp.Or(err, tooLong(raw)); err != nil {
		return fault.Operationalf("read %s: %w", path, err)
	}
	var envelope record.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("%s holds no signed record: %w", path, err)
	}
	made, err := record.Open(envelope, record.PublicKey)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	report.Record(w, made)
	return nil
}

func tooLong(raw []byte) error {
	if len(raw) > maxRecordFile {
		return errors.New("larger than any record")
	}
	return nil
}
