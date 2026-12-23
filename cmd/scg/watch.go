package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/platform"
	"github.com/data-insights-ai/rho-scg/internal/repo"
	"github.com/data-insights-ai/rho-scg/internal/report"
)

// runWatch uploads the lockfile so the platform watches its tools for
// drift, attributed to this repository. Re-running replaces the
// repository's watch set; a tool that left the lockfile stops being watched.
func runWatch(ctx context.Context, args []string) error {
	fs := newFlags("watch")
	lockfile := fs.String("lockfile", config.Load().LockfilePath, "lockfile path")
	repoFlag := fs.String("repo", "", "repository name (default: detected from CI variables or .git/config)")
	jsonOut := fs.Bool("json", false, "output the result as JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	client := newClient()
	res, err := doWatch(ctx, client, *lockfile, *repoFlag)
	if err != nil {
		return classifyEntitlement(err)
	}
	if *jsonOut {
		return report.WriteJSON(res)
	}
	report.Success(os.Stdout, "Watching %d tools for %s (%d added, %d removed); %d repositories watched.",
		res.ToolsWatched, res.Repo, res.Added, res.Removed, res.ReposWatched)
	warnFailed(res)
	report.Println(os.Stdout, "  Drift on any of them goes to your organization's webhook and intel feed.")
	return nil
}

// doWatch reads and re-verifies the lockfile (an unsigned or foreign file
// is not something to watch on somebody's behalf) and uploads it.
func doWatch(ctx context.Context, client *platform.Client, lockfilePath, repoFlag string) (*api.LockfileResponse, error) {
	if !client.IsConfigured() {
		return nil, fault.Operationalf("scg watch needs a key: run 'scg login' or set SCG_API_KEY")
	}
	lf, err := openBaseline(lockfilePath)
	if err != nil {
		return nil, err
	}
	name, err := repo.Detect(filepath.Dir(lockfilePath), repoFlag)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(lf)
	if err != nil {
		return nil, err
	}
	return client.UploadLockfile(ctx, raw, name)
}

// runUnwatch stops watching a repository, or everything.
func runUnwatch(ctx context.Context, args []string) error {
	fs := newFlags("unwatch")
	repoFlag := fs.String("repo", "", "repository to stop watching (default: detected)")
	all := fs.Bool("all", false, "stop watching every repository")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	client := newClient()
	if !client.IsConfigured() {
		return fault.Operationalf("scg unwatch needs a key: run 'scg login' or set SCG_API_KEY")
	}
	if *all {
		list, err := client.ListWatches(ctx, "")
		if err != nil {
			return classifyEntitlement(err)
		}
		n := 0
		for _, r := range list.Repos {
			if err := client.Unwatch(ctx, r.Repo, "", ""); err != nil && !errors.Is(err, platform.ErrNotFound) {
				return classifyEntitlement(err)
			}
			n++
		}
		report.Success(os.Stdout, "Stopped watching %d repositories.", n)
		return nil
	}
	name, err := repo.Detect(".", *repoFlag)
	if err != nil {
		return err
	}
	if err := client.Unwatch(ctx, name, "", ""); err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			return fmt.Errorf("%s is not watched", name)
		}
		return classifyEntitlement(err)
	}
	report.Success(os.Stdout, "Stopped watching %s.", name)
	return nil
}

// runWatches lists what the organization watches.
func runWatches(ctx context.Context, args []string) error {
	fs := newFlags("watches")
	repoFlag := fs.String("repo", "", "show the tools of one repository")
	jsonOut := fs.Bool("json", false, "output as JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	client := newClient()
	if !client.IsConfigured() {
		return fault.Operationalf("scg watches needs a key: run 'scg login' or set SCG_API_KEY")
	}
	list, err := client.ListWatches(ctx, *repoFlag)
	if err != nil {
		return classifyEntitlement(err)
	}
	if *jsonOut {
		return report.WriteJSON(list)
	}
	if len(list.Repos) == 0 {
		report.Println(os.Stdout, "Nothing is watched yet. Run 'scg watch' in a repository with an scg.lock.")
		return nil
	}
	if *repoFlag == "" {
		report.Printf(os.Stdout, "%s watches %d tools in %d repositories", list.Organization, list.Total, len(list.Repos))
		if list.RepoLimit > 0 {
			report.Printf(os.Stdout, " (plan limit: %d)", list.RepoLimit)
		}
		report.Println(os.Stdout)
		for _, r := range list.Repos {
			name := r.Repo
			if name == "" {
				name = "(no repository)"
			}
			report.Printf(os.Stdout, "  %-50s %4d tools   updated %s\n", name, r.Tools, r.UpdatedAt.UTC().Format("2006-01-02"))
		}
		return nil
	}
	for _, w := range list.Watches {
		report.Printf(os.Stdout, "  %-14s %s\n", w.Ecosystem, w.Reference)
	}
	return nil
}

// classifyEntitlement turns a plan refusal into an operational exit: it is
// not a finding about the dependencies.
func classifyEntitlement(err error) error {
	if errors.Is(err, platform.ErrNotEntitled) || errors.Is(err, platform.ErrUnauthorized) {
		return fault.Operationalf("%w", err)
	}
	return err
}

// watchAfterWrite is init/update --watch: upload what was just written.
func watchAfterWrite(ctx context.Context, lockfilePath, repoFlag string) error {
	client := newClient()
	res, err := doWatch(ctx, client, lockfilePath, repoFlag)
	if err != nil {
		return classifyEntitlement(err)
	}
	report.Success(os.Stdout, "Watching %d tools for %s.", res.ToolsWatched, res.Repo)
	warnFailed(res)
	return nil
}

// warnFailed says when some of the tools get no alerts.
func warnFailed(res *api.LockfileResponse) {
	if res.Failed > 0 {
		report.Warning(os.Stdout, "%d tools could not be registered and get no alerts; run scg watch again.", res.Failed)
	}
}
