package scope

import (
	"regexp"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/parser"
)

// Match is a secret of the environment that a profile forbids.
type Match struct{ Secret, Pattern, Reason string }

// Forbidden names the secrets a tool's profile forbids. A pattern that
// does not compile is an error: skipping it would let through the very secret
// the rule exists to block.
func Forbidden(profile *api.ProfileResponse, secrets []string) ([]Match, error) {
	compiled, err := compileForbidden(profile.ForbiddenSecrets)
	if err != nil {
		return nil, err
	}
	var found []Match
	for _, secret := range secrets {
		for i, re := range compiled {
			if re.MatchString(secret) {
				rule := profile.ForbiddenSecrets[i]
				found = append(found, Match{Secret: secret, Pattern: rule.Pattern, Reason: rule.Reason})
				break
			}
		}
	}
	return found, nil
}

// compileForbidden compiles a profile's patterns in their order, so that a
// match can be reported against its rule.
func compileForbidden(specs []api.ForbiddenSpec) ([]*regexp.Regexp, error) {
	patterns := make([]string, len(specs))
	for i, s := range specs {
		patterns[i] = s.Pattern
	}
	return CompileSecretPatterns(patterns)
}

// BaseRef strips @version from a reference.
func BaseRef(reference string) string {
	if idx := strings.LastIndex(reference, "@"); idx >= 0 {
		return reference[:idx]
	}
	return reference
}

// FindStep returns the tool of the named step. Two jobs may each have a step of
// that name: checking either of two different tools would be a guess.
func FindStep(workflows []*parser.WorkflowFile, jobName, stepName string) (*parser.ToolRef, error) {
	var found *parser.ToolRef
	for _, wf := range workflows {
		for i, t := range wf.Tools {
			if t.StepName != stepName || jobName != "" && t.JobName != jobName {
				continue
			}
			if found != nil && found.Reference != t.Reference {
				return nil, fault.Usagef("step %q uses %s in job %q and %s in job %q; name the job with --job",
					stepName, found.Reference, found.JobName, t.Reference, t.JobName)
			}
			found = &wf.Tools[i]
		}
	}
	if found == nil {
		return nil, fault.Usagef("step %q not found or has no tool reference", stepName)
	}
	return found, nil
}
