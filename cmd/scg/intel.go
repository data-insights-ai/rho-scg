package main

import (
	"context"
	"os"
	"strings"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/report"
)

type intelOptions struct {
	limit   int
	jsonOut bool
	watched bool
	private bool
	stix    bool
}

// doIntel prints threat-intel events: the public feed by default, the
// organization's watched tools with --watched, its private feed with
// --private (as JSON, text or a STIX bundle).
func doIntel(ctx context.Context, o intelOptions) error {
	client := newClient()

	switch {
	case o.private && o.stix:
		raw, err := client.PrivateIntelSTIX(ctx, o.limit)
		if err != nil {
			return err
		}
		report.Println(os.Stdout, string(raw))
		return nil
	case o.private:
		events, err := client.PrivateIntel(ctx, o.limit)
		if err != nil {
			return err
		}
		if o.jsonOut {
			return report.WriteJSON(events)
		}
		if len(events) == 0 {
			report.Println(os.Stdout, "No events in your private feed.")
			return nil
		}
		for _, e := range events {
			repos := ""
			if len(e.Repos) > 0 {
				repos = "  [" + strings.Join(e.Repos, ", ") + "]"
			}
			report.Printf(os.Stdout, "%s  [%-8s] %-14s %s — %s%s\n",
				e.Timestamp.UTC().Format("2006-01-02T15:04:05Z"), e.Severity, e.Type, e.Tool, e.Summary, repos)
		}
		return nil
	}

	var events []api.IntelEvent
	var err error
	if o.watched {
		events, err = client.WatchedIntel(ctx, o.limit)
	} else {
		events, err = client.RecentIntel(ctx, o.limit)
	}
	if err != nil {
		return err
	}
	if o.jsonOut {
		return report.WriteJSON(events)
	}
	if len(events) == 0 {
		report.Println(os.Stdout, "No recent intel events.")
		return nil
	}
	for _, e := range events {
		report.Printf(os.Stdout, "%s  [%-8s] %-12s %s — %s\n",
			e.Timestamp.UTC().Format("2006-01-02T15:04:05Z"),
			e.Severity, e.Type, e.Tool, e.Summary)
	}
	return nil
}
