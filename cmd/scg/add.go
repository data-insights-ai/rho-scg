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
	"github.com/data-insights-ai/rho-scg/internal/policy"
	"github.com/data-insights-ai/rho-scg/internal/report"
)

// askAgain is how long the platform gets to read the history of a version
// somebody asks for the first time.
const askAgain = 4 * time.Second

// newAdvisor judges packages by the policy of the repository dir lies in.
func newAdvisor(client *platform.Client, dir string) (advise.Advisor, error) {
	rules, err := policy.Find(dir)
	if err != nil {
		return advise.Advisor{}, fault.Operationalf("read policy: %w", err)
	}
	return advise.Advisor{Platform: client, Policy: rules, Again: askAgain}, nil
}

func runAdd(ctx context.Context, args []string) error {
	fs := newFlags("add")
	eco := fs.String("ecosystem", "", "npm or pypi (default: from the project's files, or from a prefix as in pypi:flask)")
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
	err = finish(*jsonOut, &report.Document{Command: "add"}, func() (err error) {
		checking, cancel := withCommandDeadline(ctx, limit)
		defer cancel()
		answers, err = checkBefore(checking, newClient(), manager, packages, installs)
		return classifyDeadline(checking, err, limit)
	}, func(result *report.Document) string {
		result.Advice = answers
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
	command := manager.Args(checked)
	report.Printf(os.Stdout, "\n  %s\n\n", report.Dim(manager.Name+" "+strings.Join(command, " ")))
	if err := manager.Run(ctx, ".", command); err != nil {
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
	if eco != "" && eco != api.EcoNPM && eco != api.EcoPyPI {
		return m, nil, fault.Usagef("--ecosystem is npm or pypi, not %q", eco)
	}
	of := func(name string) api.Ecosystem {
		for _, e := range []api.Ecosystem{api.EcoNPM, api.EcoPyPI} {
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
		if m, err = install.Detect(".", eco); err != nil {
			return m, nil, &fault.Usage{Err: err}
		}
		eco = m.Ecosystem
	}
	for _, name := range names {
		packages = append(packages, install.Parse(of(name), name))
	}
	return m, packages, nil
}

// checkBefore answers for the packages, and with a key also for what they bring
// along. Its error is nil if they may be installed.
func checkBefore(ctx context.Context, client *platform.Client, m install.Manager, packages []install.Package, mayAsk bool) ([]advise.Answer, error) {
	advisor, err := newAdvisor(client, ".")
	if err != nil {
		return nil, err
	}
	report.Println(os.Stdout)
	answers := advisor.Advise(ctx, packages)
	report.Advice(os.Stdout, answers)
	if action, _ := advise.Strictest(answers); action != policy.Block && m.Name != "" {
		brought, err := broughtAlong(ctx, client, advisor, m, answers)
		if err != nil {
			return answers, err
		}
		answers = append(answers, brought...)
	}
	return answers, decide(answers, mayAsk)
}

// broughtAlong checks the dependencies an install would add. Without a key the
// allowance is too small for them: express brings sixty.
func broughtAlong(ctx context.Context, client *platform.Client, advisor advise.Advisor, m install.Manager, named []advise.Answer) ([]advise.Answer, error) {
	const later = "What they bring along was not checked%s. 'scg check' compares it with your record afterwards."
	var exact []install.Package
	for _, a := range named {
		if a.Package.Exact() && a.Package.Unclear == "" {
			exact = append(exact, a.Package)
		}
	}
	if len(exact) == 0 {
		return nil, nil
	}
	if !client.IsConfigured() {
		report.Printf(os.Stdout, "\n  %s\n", report.Dim(fmt.Sprintf(later, "; that needs a key (scg login)")))
		return nil, nil
	}
	packages, ok, err := m.Brings(ctx, ".", exact)
	if err != nil {
		return nil, fault.Operationalf("%w", err)
	}
	if !ok {
		report.Printf(os.Stdout, "\n  %s\n", report.Dim(fmt.Sprintf(later, ": "+m.Name+" does not list it beforehand")))
		return nil, nil
	}
	packages = slices.DeleteFunc(packages, func(p install.Package) bool {
		return slices.ContainsFunc(exact, func(e install.Package) bool { return e.Name == p.Name && e.Version == p.Version })
	})
	answers := advisor.Advise(ctx, packages)
	remarkable := slices.DeleteFunc(slices.Clone(answers), func(a advise.Answer) bool { return a.Action == policy.Allow })
	report.Printf(os.Stdout, "\n  They bring along %d packages; %d of them need a look.\n", len(answers), len(remarkable))
	report.Advice(os.Stdout, remarkable)
	return answers, nil
}

// decide turns the answers into the result of the command.
func decide(answers []advise.Answer, mayAsk bool) error {
	action, unchecked := advise.Strictest(answers)
	switch {
	case action == policy.Allow:
		return nil
	case action == policy.Block:
		return errors.New("refused by the policy of this repository")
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
	return errors.New("a person has to decide this: install it yourself, or record an exception in " + policy.FileName)
}
