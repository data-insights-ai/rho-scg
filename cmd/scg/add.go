package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/advise"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/install"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/private"
	"github.com/data-insights-ai/rho-scg/internal/report"
	"github.com/data-insights-ai/rho-scg/internal/rules"
	"github.com/data-insights-ai/rho-scg/policy"
)

// askAgain is how long the platform gets to read the history of a version
// somebody asks for the first time.
const askAgain = 4 * time.Second

// newAdvisor judges packages by the policies that apply in dir. Without one of
// them it could allow what that one refuses, so there is no advisor then.
func newAdvisor(ctx context.Context, client *platform.Client, dir string) (advise.Advisor, error) {
	policies, err := rules.Read(ctx, client, dir)
	if err != nil {
		return advise.Advisor{}, fault.Operationalf("%w", err)
	}
	client.Private = private.New(policies.OfRepository(), dir).Has
	return advise.Advisor{Platform: client, Policies: policies, Again: askAgain}, nil
}

func runAdd(ctx context.Context, args []string) error {
	fs := newFlags("add")
	eco := fs.String("ecosystem", "", install.Names+" (default: from the project's files, or from a prefix as in pypi:flask)")
	dryRun := fs.Bool("dry-run", false, "only check, install nothing")
	jsonOut := fs.Bool("json", false, "output the answer as JSON; installs nothing")
	timeout := fs.String("timeout", "", "time limit for the check, e.g. 90s or 5m (0 disables)")
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return fault.Usagef("which package? For example: scg add express, or scg add pypi:flask==3.1.2")
	}
	limit, err := parseTimeout(*timeout)
	if err != nil {
		return err
	}
	installs := !*dryRun && !*jsonOut
	manager, packages, err := toInstall(names, api.Ecosystem(*eco), installs)
	if err != nil {
		return err
	}
	var answers []advise.Answer
	var dependencies string
	var plan *install.Plan
	err = finish(*jsonOut, &report.Document{Command: "add"}, func() (err error) {
		checking, cancel := withCommandDeadline(ctx, limit)
		defer cancel()
		answers, dependencies, plan, err = checkBefore(checking, newClient(), manager, packages, installs)
		return classifyDeadline(checking, err, limit)
	}, func(result *report.Document) string {
		result.Advice, result.Dependencies = answers, dependencies
		if action, _ := advise.Strictest(answers); action == policy.Block {
			return "blocked"
		}
		return "ask"
	})
	if err != nil || !installs {
		return err
	}
	checked := make([]install.Package, 0, len(packages))
	for _, a := range answers[:len(packages)] {
		if !a.Package.Exact() || a.Package.Unclear != "" {
			return fmt.Errorf("%s has no version that was checked; install it with %s yourself if you trust it", a.Reference, manager.Name)
		}
		checked = append(checked, a.Package)
	}
	command, note := manager.Args(checked), ""
	if plan != nil {
		command, note = manager.PlannedArgs(), "   (from the lock file that was checked)"
	}
	report.Printf(os.Stdout, "\n  %s\n\n", report.Dim(manager.Name+" "+strings.Join(command, " ")+note))
	if plan != nil {
		err = manager.Install(ctx, ".", *plan)
	} else {
		err = manager.Run(ctx, ".", command)
	}
	if err != nil {
		return fault.Operationalf("%s: %w", manager.Name, err)
	}
	return nil
}

// parseMixed reads flags before, between and after the other arguments.
func parseMixed(fs *flag.FlagSet, args []string) (others []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, &fault.Usage{Err: err}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return others, nil
		}
		if len(args) > len(rest) && args[len(args)-len(rest)-1] == "--" {
			return append(others, rest...), nil
		}
		others, args = append(others, rest[0]), rest[1:]
	}
}

// toInstall says which packages are meant, and what installs them. The manager
// is only needed for that.
func toInstall(names []string, eco api.Ecosystem, needManager bool) (m install.Manager, packages []install.Package, err error) {
	if eco != "" && !slices.Contains(install.Ecosystems, eco) {
		return m, nil, fault.Usagef("--ecosystem is %s, not %q", install.Names, eco)
	}
	of := func(name string) api.Ecosystem {
		for _, e := range install.Ecosystems {
			if strings.HasPrefix(name, string(e)+":") {
				return e
			}
		}
		return eco
	}
	for _, name := range names {
		if e := of(name); eco == "" {
			eco = e
		} else if needManager && e != eco {
			return m, nil, fault.Usagef("one install takes packages of one ecosystem")
		}
	}
	unnamed := slices.ContainsFunc(names, func(n string) bool { return of(n) == "" })
	if needManager || unnamed {
		if m, err = install.Detect(".", eco, names...); err != nil {
			return m, nil, &fault.Usage{Err: err}
		}
		eco = m.Ecosystem
	}
	for _, name := range names {
		packages = append(packages, install.Parse(of(name), name))
	}
	return m, packages, nil
}

const depsChecked = "checked"

// checkBefore answers for the packages and for what they bring along, as far as
// that can be known; dependencies says how far. Its error is nil if they may be
// installed; plan is what was compared, nil where that was not possible.
func checkBefore(ctx context.Context, client *platform.Client, m install.Manager, packages []install.Package, mayAsk bool) (answers []advise.Answer, dependencies string, plan *install.Plan, err error) {
	advisor, err := newAdvisor(ctx, client, ".")
	if err != nil {
		return nil, "", nil, err
	}
	advisor.Private = private.New(advisor.Policies.OfRepository(), ".")
	report.Println(os.Stdout)
	answers = advisor.Advise(ctx, packages)
	dependencies = "not checked: only the named packages were looked at"
	var brought []advise.Answer
	if action, _ := advise.Strictest(answers); action != policy.Block && m.Name != "" {
		dependencies, brought, plan, err = compareWithPlan(ctx, client, advisor, m, answers)
		if err != nil {
			return answers, dependencies, nil, err
		}
	}
	report.Advice(os.Stdout, answers)
	remarkable := slices.DeleteFunc(slices.Clone(brought), func(a advise.Answer) bool { return a.Action == policy.Allow })
	if dependencies == depsChecked {
		report.Printf(os.Stdout, "\n  Packages they bring along: %d; %d of them need a look.\n", len(brought), len(remarkable))
	} else {
		report.Printf(os.Stdout, "\n  %s\n", report.Dim("What they bring along was "+dependencies+". 'scg check' compares it with your record afterwards."))
	}
	report.Advice(os.Stdout, remarkable)
	answers = append(answers, brought...)
	return answers, dependencies, plan, decide(answers, mayAsk)
}

// compareWithPlan has the package manager say which files it would install. The
// named ones must be those the registry they belong to has; their answers are changed if
// not. The others are judged like them with a key: without one the allowance is
// too small, express brings sixty.
func compareWithPlan(ctx context.Context, client *platform.Client, advisor advise.Advisor, m install.Manager, named []advise.Answer) (dependencies string, brought []advise.Answer, planned *install.Plan, err error) {
	isPrivate := func(p install.Package) bool { return client.Private(string(p.Ecosystem), p.Name) }
	var exact []install.Package
	var at []int
	for i, a := range named {
		if a.Package.Exact() && a.Package.Unclear == "" {
			exact, at = append(exact, a.Package), append(at, i)
		}
	}
	if len(exact) == 0 {
		return "not checked: nothing is known about the package itself", nil, nil, nil
	}
	plan, err := m.Plan(ctx, ".", exact)
	if errors.Is(err, install.ErrNoPlan) {
		if where := install.Elsewhere(".", exact); where != "" {
			for _, i := range at {
				if isPrivate(named[i].Package) {
					continue // and not checked anyway
				}
				named[i].Uncheck("this project may take it from another registry than the public one (" + where + "), and " + m.Name + " does not say which file it would install")
			}
		}
		return "not checked: " + err.Error(), nil, nil, nil
	}
	if err != nil {
		return "", nil, nil, fault.Operationalf("prepare the install: %w", err)
	}
	plan.Brought = slices.DeleteFunc(plan.Brought, func(p install.Package) bool {
		return p.Entry.Raw != "" && !advisor.Private.Refuses(p.Entry)
	})
	for n, i := range at {
		named[i].Compare(advisor.Policies, plan.Named[n])
	}
	if client.IsConfigured() {
		return depsChecked, advisor.Advise(ctx, plan.Brought), &plan, nil
	}
	// Where they come from costs no question to the platform. A lock file of pnpm
	// does not name another registry; the settings do. One of Cargo names every source.
	for i, p := range plan.Brought {
		if p.Ecosystem != api.EcoCargo && p.Unclear == "" && p.Address == "" && !isPrivate(p) {
			if where := install.Elsewhere(".", []install.Package{p}); where != "" {
				plan.Brought[i].Unclear = "may come from another registry than the public one (" + where + ")"
			}
		}
	}
	foreign := slices.DeleteFunc(plan.Brought, func(p install.Package) bool { return p.Unclear == "" && p.Address == "" && !isPrivate(p) })
	for i, p := range foreign {
		if p.Unclear == "" && !isPrivate(p) {
			foreign[i].Unclear = "comes from " + p.Address + ", not from the public registry"
		}
	}
	return "not checked, except for where it comes from; the rest needs a key (scg login)", advisor.Advise(ctx, foreign), &plan, nil
}

// decide turns the answers into the result of the command.
func decide(answers []advise.Answer, mayAsk bool) error {
	action, unchecked := advise.Strictest(answers)
	switch {
	case action == policy.Allow:
		return nil
	case action == policy.Block:
		return errors.New("refused by the policy")
	case mayAsk && term.IsTerminal(int(os.Stdin.Fd())):
		report.Printf(os.Stdout, "\n  Install anyway? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if answer := strings.ToLower(strings.TrimSpace(line)); answer == "y" || answer == "yes" {
			return nil
		}
		return errors.New("not installed")
	case unchecked:
		return fault.Operationalf("not everything could be checked, so nothing was installed")
	}
	return errors.New("a person has to decide this: install it yourself, or have an exception recorded in the policy that asks (" + policy.FileName + ", or that of your organization)")
}
