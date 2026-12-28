package main

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/advise"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/install"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/policy"
)

// hookTimeout is far below what Claude Code allows: past its limit the command
// would run unchecked.
const hookTimeout = 45 * time.Second

// policyTimeout is how long somebody waits for the policy of the organization
// before the answer is "ask".
const policyTimeout = 10 * time.Second

func quickAdvisor(ctx context.Context, client *platform.Client, dir string) (advise.Advisor, error) {
	ctx, cancel := context.WithTimeout(ctx, policyTimeout)
	defer cancel()
	return newAdvisor(ctx, client, dir)
}

// runHook answers a PreToolUse hook of Claude Code for its Bash tool.
func runHook(ctx context.Context, args []string) error {
	if err := parseFlags(newFlags("hook"), args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	return doHook(ctx, newClient(), os.Stdin, os.Stdout)
}

// doHook says nothing if nothing stands against the command: "allow" would skip
// the question Claude Code itself may have for the user.
func doHook(ctx context.Context, client *platform.Client, in io.Reader, out io.Writer) error {
	var call struct {
		Tool  string `json:"tool_name"`
		Dir   string `json:"cwd"`
		Input struct {
			Command string `json:"command"`
		} `json:"tool_input"`
	}
	if err := json.NewDecoder(io.LimitReader(in, 16<<20)).Decode(&call); err != nil {
		return fault.Usagef("this command is for the hooks of Claude Code, which describe a tool call on standard input: %w", err)
	}
	if call.Tool != "Bash" {
		return nil
	}
	packages := install.Commands(call.Input.Command, call.Dir)
	if len(packages) == 0 {
		return nil
	}
	// A command can go to another repository, which has its own policy and its own
	// private packages.
	byDir := map[string][]install.Package{}
	for _, p := range packages {
		byDir[p.Dir] = append(byDir[p.Dir], p)
	}
	action, reasons := policy.Allow, []string{}
	for _, dir := range slices.Sorted(maps.Keys(byDir)) {
		advisor, err := quickAdvisor(ctx, client, dir)
		if err != nil {
			action, reasons = policy.Worse(action, policy.Ask), append(reasons, err.Error())
			continue
		}
		answers := advisor.Advise(ctx, byDir[dir])
		strictest, _ := advise.Strictest(answers)
		action = policy.Worse(action, strictest)
		if why := advise.Explain(answers); why != "" {
			reasons = append(reasons, why)
		}
	}
	decision := map[policy.Action]string{policy.Ask: "ask", policy.Block: "deny"}[action]
	if decision == "" {
		return nil
	}
	return json.NewEncoder(out).Encode(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": "SCG: " + strings.Join(reasons, "\n"),
	}})
}
