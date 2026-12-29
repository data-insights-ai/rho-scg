package advise

import (
	"testing"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/install"
	"github.com/data-insights-ai/rho-scg/policy"
	"github.com/data-insights-ai/rho-scg/record"
)

func TestCompare(t *testing.T) {
	p := install.Parse(api.EcoNPM, "a@1.0.0")
	answer := func(action policy.Action, rule string) Answer {
		a := Answer{Package: p, Ecosystem: "npm", Reference: "a@1.0.0", Hash: "sha512-aA=="}
		a.Action, a.Reasons = action, []record.Reason{{Reason: policy.Reason{Rule: rule}}}
		return a
	}
	other, foreign := p, p
	other.Integrity = "sha512-YmFk"
	foreign.Address = "https://x/a.tgz"
	for name, tt := range map[string]struct {
		a         Answer
		p         install.Package
		want      policy.Action
		unchecked bool
	}{
		"another file":                {answer(policy.Allow, api.NoticeRecent), other, policy.Block, false},
		"from elsewhere, no digest":   {answer(policy.Allow, api.NoticeRecent), foreign, policy.Ask, true},
		"refused already":             {answer(policy.Block, api.NoticeRecent), foreign, policy.Block, true},
		"private, with an exception":  {answer(policy.Allow, policy.RuleNotFound), foreign, policy.Allow, false},
		"private, and to be asked of": {answer(policy.Ask, policy.RuleNotFound), other, policy.Ask, false},
	} {
		if tt.a.Compare(nil, tt.p); tt.a.Action != tt.want || (tt.a.Unchecked != "") != tt.unchecked || len(tt.a.Reasons) == 0 {
			t.Errorf("%s: %+v", name, tt.a)
		}
	}
}
