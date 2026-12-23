package main

import (
	"regexp"

	"github.com/data-insights-ai/rho-scg/platform"
	"github.com/data-insights-ai/rho-scg/scoper"
)

// secretMatch is a secret of the environment that a profile forbids.
type secretMatch struct{ Secret, Pattern, Reason string }

// forbiddenSecrets names the secrets a tool's profile forbids. A pattern that
// does not compile is an error: skipping it would let through the very secret
// the rule exists to block.
func forbiddenSecrets(profile *platform.ProfileResponse, secrets []string) ([]secretMatch, error) {
	compiled, err := compileForbidden(profile.ForbiddenSecrets)
	if err != nil {
		return nil, err
	}
	var found []secretMatch
	for _, secret := range secrets {
		for i, re := range compiled {
			if re.MatchString(secret) {
				rule := profile.ForbiddenSecrets[i]
				found = append(found, secretMatch{Secret: secret, Pattern: rule.Pattern, Reason: rule.Reason})
				break
			}
		}
	}
	return found, nil
}

// compileForbidden compiles a profile's patterns in their order, so that a
// match can be reported against its rule.
func compileForbidden(specs []platform.ForbiddenSpec) ([]*regexp.Regexp, error) {
	patterns := make([]string, len(specs))
	for i, s := range specs {
		patterns[i] = s.Pattern
	}
	return scoper.CompileSecretPatterns(patterns)
}
