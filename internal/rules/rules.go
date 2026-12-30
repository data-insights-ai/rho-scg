// Package rules brings together the policies that apply to a repository: its own
// and the one of its organization.
package rules

import (
	"context"
	"errors"
	"fmt"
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
	policy.Policy
}

// Set are the policies that apply together.
type Set []Policy

// Verdict is the strictest answer of all policies, with the reasons of each.
type Verdict struct {
	Action  policy.Action   `json:"action"`
	Reasons []record.Reason `json:"reasons,omitempty"`
}

// Read returns the policy of the repository dir lies in, and the one of the
// organization the client has a key of. There is no set without all of them.
func Read(ctx context.Context, client *platform.Client, dir string) (Set, error) {
	set, err := Repository(dir)
	if err != nil {
		return nil, err
	}
	if set, err = set.WithOrganization(ctx, client); err != nil {
		return nil, err
	}
	return set, nil
}

// Repository reads the policy of the repository dir lies in. It declares which
// packages are private, so it comes before every request that names one: if it
// cannot be read, nobody knows which names must stay here.
func Repository(dir string) (Set, error) {
	p, err := policy.Find(dir)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	if p.Path == "" {
		return nil, nil
	}
	return Set{{record.SourceRepository, p}}, nil
}

// WithOrganization adds the policy of the organization. Beside an error stands the
// set without it: that may refuse something, but it is not all that applies.
func (s Set) WithOrganization(ctx context.Context, client *platform.Client) (Set, error) {
	text, err := client.OrganizationPolicy(ctx)
	if errors.Is(err, platform.ErrNotConfigured) || err == nil && text == "" {
		return s, nil
	}
	var p policy.Policy
	if err == nil {
		p, err = policy.Read(strings.NewReader(text)) // it may not declare private packages
	}
	if err != nil {
		return s, fmt.Errorf("the policy of your organization could not be read: %w", err)
	}
	return append(Set{{record.SourceOrganization, p}}, s...), nil
}

// OfRepository is the policy that declares the private packages.
func (s Set) OfRepository() policy.Policy {
	for _, p := range s {
		if p.Source == record.SourceRepository {
			return p.Policy
		}
	}
	return policy.Default()
}

// Problem says for a record why the policy of the organization is missing. The
// text of the error stays here: it can quote the policy.
func Problem(err error) string {
	why := "it is not a valid policy"
	switch {
	case errors.Is(err, platform.ErrNoWorkflowToken):
		why = "GitHub gave the workflow no token for it"
	case errors.Is(err, platform.ErrUnauthorized):
		why = "the platform rejected the key"
	case errors.Is(err, platform.ErrRateLimited):
		why = "the request limit of the platform was reached"
	case errors.Is(err, platform.ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
		why = "the platform did not answer"
	}
	return "The policy of the organization was not applied: " + why + "."
}

// Judge asks every policy by itself, so an exception in one lifts no rule of the
// other. Without any, the defaults answer.
func (s Set) Judge(f policy.Facts, now time.Time) Verdict {
	if len(s) == 0 {
		s = Set{{SourceDefault, policy.Default()}}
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
