// Package rules brings together the policies that apply to a repository: its own
// and the one of its organization.
package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
)

// SourceDefault is where the rules come from if nobody wrote a policy.
const SourceDefault = "default"

// Policy is a policy and where it came from.
type Policy struct {
	Source string
	// SHA256 is the hex digest of its text.
	SHA256 string
	policy.Policy
}

// Set are the policies that apply together.
type Set []Policy

// Verdict is the strictest answer of all policies, with the reasons of each.
type Verdict struct {
	Action  policy.Action   `json:"action"`
	Reasons []record.Reason `json:"reasons,omitempty"`
}

// Read returns the policy of the organization the client has a key of, and the
// one of the repository dir lies in. Beside an error stands what could be read: it
// may refuse something, but it is not all that applies.
func Read(ctx context.Context, client *platform.Client, dir string) (Set, error) {
	var set Set
	var errs []error
	if client.IsConfigured() {
		text, err := client.OrganizationPolicy(ctx)
		if err == nil && text != "" {
			err = set.add(record.SourceOrganization, "", []byte(text))
		}
		if err != nil {
			errs = append(errs, &unread{record.SourceOrganization, fmt.Errorf("the policy of your organization could not be read: %w", err)})
		}
	}
	if err := set.addRepository(dir); err != nil {
		errs = append(errs, &unread{record.SourceRepository, fmt.Errorf("read policy: %w", err)})
	}
	return set, errors.Join(errs...)
}

// unread is a policy that could not be read.
type unread struct {
	source string
	error
}

func (u *unread) Unwrap() error { return u.error }

// Problems says for a record which policies an error of Read is about. The text
// of the error stays here: it can quote the policy and name local paths.
func Problems(err error) []string {
	all, ok := err.(interface{ Unwrap() []error }) //nolint:errorlint // what errors.Join made in Read
	if !ok {
		return nil
	}
	var out []string
	for _, one := range all.Unwrap() {
		u, ok := errors.AsType[*unread](one)
		if !ok {
			continue
		}
		why := "it is not a valid policy, or not readable"
		switch {
		case errors.Is(u, platform.ErrUnauthorized):
			why = "the platform rejected the key"
		case errors.Is(u, platform.ErrRateLimited):
			why = "the request limit of the platform was reached"
		case errors.Is(u, platform.ErrUnavailable), errors.Is(u, context.DeadlineExceeded):
			why = "the platform did not answer"
		}
		out = append(out, "The policy of the "+u.source+" was not applied: "+why+".")
	}
	return out
}

func (s *Set) addRepository(dir string) error {
	found, err := policy.Find(dir)
	if err != nil || found.Path == "" {
		return err
	}
	f, err := os.Open(found.Path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, policy.MaxFile+1))
	if err != nil {
		return err
	}
	return s.add(record.SourceRepository, found.Path, text)
}

// add judges by the very text whose digest it notes.
func (s *Set) add(source, path string, text []byte) error {
	p, err := policy.Read(bytes.NewReader(text))
	if err != nil {
		return err
	}
	p.Path = path
	sum := sha256.Sum256(text)
	*s = append(*s, Policy{Source: source, SHA256: hex.EncodeToString(sum[:]), Policy: p})
	return nil
}

// Judge asks every policy by itself, so an exception in one lifts no rule of the
// other. Without any, the defaults answer.
func (s Set) Judge(f policy.Facts, now time.Time) Verdict {
	if len(s) == 0 {
		s = Set{{Source: SourceDefault, Policy: policy.Default()}}
	}
	v := Verdict{Action: policy.Allow}
	for _, p := range s {
		one := p.Judge(f, now)
		v.Action = policy.Worse(v.Action, one.Action)
		for _, r := range one.Reasons {
			v.Reasons = append(v.Reasons, record.Reason{Source: p.Source, Reason: r})
		}
	}
	return v
}

// Named are the policies as a record names them.
func (s Set) Named() []record.Policy {
	var out []record.Policy
	for _, p := range s {
		out = append(out, record.Policy{Source: p.Source, SHA256: p.SHA256})
	}
	return out
}

// Of says whose policy a source is, in brackets after a reason; nothing for the
// defaults.
func Of(source string) string {
	if source == "" || source == SourceDefault {
		return ""
	}
	return " (policy of the " + source + ")"
}

// Accepted says why an exception lets something pass, and who made it.
func Accepted(r policy.Reason) string {
	if strings.TrimSpace(r.AcceptedBy) == "" {
		return "accepted: " + r.Accepted
	}
	return "accepted by " + r.AcceptedBy + ": " + r.Accepted
}
