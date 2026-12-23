// Package lookup asks the platform for many references at once.
package lookup

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Ref identifies one distinct thing to resolve. A lockfile records a
// tool entry per step, so the same action appears once per step that uses it —
// four times for actions/checkout@v4 in this repo's own lockfile. Resolving per
// entry spent four requests to ask one question, against a budget of twenty an
// hour.
type Ref struct {
	Ecosystem string
	Reference string
}

// Result is what resolving one unique reference produced.
type Result struct {
	Resolution *resolver.Resolution
	Stale      bool
	StaleAge   time.Duration
	Err        error
}

// maxConcurrentResolves bounds parallelism. The work is entirely network-bound,
// so some concurrency is free latency; too much just trips the rate limiter
// faster and reads as a burst to the platform.
const maxConcurrentResolves = 8

// Resolve resolves every distinct reference concurrently.
func Resolve(
	ctx context.Context,
	refs []Ref,
	resolvers map[api.Ecosystem]resolver.Resolver,
	log *slog.Logger,
) map[Ref]Result {
	results := make(map[Ref]Result, len(refs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentResolves)

	// One request per ecosystem for the whole lockfile, so a CI run costs
	// one call against the rate limit instead of one per tool. The
	// per-reference calls below are then answered from the cache.
	prefetch(ctx, refs, resolvers, log)

	for _, u := range refs {
		wg.Add(1)
		go func(u Ref) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				results[u] = Result{Err: ctx.Err()}
				mu.Unlock()
				return
			}

			res, ok := resolvers[api.Ecosystem(u.Ecosystem)]
			if !ok {
				mu.Lock()
				results[u] = Result{Err: fmt.Errorf("no resolver for ecosystem %q", u.Ecosystem)}
				mu.Unlock()
				return
			}

			log.Info("resolving", "ref", u.Reference, "ecosystem", u.Ecosystem)

			out := Result{}
			live, err := res.Resolve(ctx, u.Reference)
			if err != nil {
				out.Err = err
			} else {
				out.Resolution = live
				// The platform reports whether its own answer is older than the
				// freshness budget for the ecosystem. A stale digest matching a
				// stale lockfile is not evidence of anything — both sides came
				// from the same unrefreshed record — so it must not be counted
				// as verified.
				if meta, ok := res.(resolver.FreshnessReporter); ok {
					out.Stale, out.StaleAge = meta.Freshness(u.Reference)
				}
			}

			mu.Lock()
			results[u] = out
			mu.Unlock()
		}(u)
	}

	wg.Wait()
	return results
}

// prefetcher is a resolver that can answer many references in one call.
type prefetcher interface {
	Prefetch(ctx context.Context, references []string) error
}

func prefetch(ctx context.Context, refs []Ref, resolvers map[api.Ecosystem]resolver.Resolver, log *slog.Logger) {
	byEco := map[api.Ecosystem][]string{}
	for _, u := range refs {
		byEco[api.Ecosystem(u.Ecosystem)] = append(byEco[api.Ecosystem(u.Ecosystem)], u.Reference)
	}
	for eco, list := range byEco {
		p, ok := resolvers[eco].(prefetcher)
		if !ok || len(list) < 2 {
			continue
		}
		if err := p.Prefetch(ctx, list); err != nil {
			log.Info("batch resolve unavailable; resolving one by one", "ecosystem", eco, "err", err)
		}
	}
}

func Compare(a, b Ref) int {
	return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Reference, b.Reference))
}
