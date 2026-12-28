package platform

import (
	"context"
	"sync"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Resolver uses the SCG Platform API for resolution instead of
// calling registries directly. Faster (pre-computed), no rate limits.
type Resolver struct {
	client    *Client
	ecosystem api.Ecosystem

	// freshness records what the platform said about the age of each answer,
	// so callers can refuse to treat a stale digest as a verified one.
	mu        sync.Mutex
	freshness map[string]freshnessInfo
}

type freshnessInfo struct {
	stale  bool
	age    time.Duration
	answer *resolver.Resolution
}

// NewResolver creates a resolver backed by the platform API.
func NewResolver(client *Client, eco api.Ecosystem) *Resolver {
	return &Resolver{
		client:    client,
		ecosystem: eco,
		freshness: make(map[string]freshnessInfo),
	}
}

// Prefetch asks the platform for every reference at once (one request)
// so the Resolve calls that follow are served from the cache. Errors are
// not fatal: a platform without the batch endpoint, or a failed batch,
// leaves Resolve to ask one by one.
func (r *Resolver) Prefetch(ctx context.Context, references []string) error {
	refs := make([]api.BatchRef, 0, len(references))
	for _, ref := range references {
		refs = append(refs, api.BatchRef{Ecosystem: string(r.ecosystem), Reference: ref})
	}
	_, err := r.client.ResolveBatch(ctx, refs)
	return err
}

// Freshness reports whether the platform's answer for reference was stale.
func (r *Resolver) Freshness(reference string) (bool, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	info := r.freshness[reference]
	return info.stale, info.age
}

// Ecosystem returns which ecosystem this resolver handles.
func (r *Resolver) Ecosystem() api.Ecosystem {
	return r.ecosystem
}

// Resolve fetches a pre-computed digest from the platform.
func (r *Resolver) Resolve(ctx context.Context, reference string) (*resolver.Resolution, error) {
	resp, err := r.client.Resolve(ctx, string(r.ecosystem), reference)
	if err != nil {
		return nil, err
	}

	// ResolvedAt is the platform's own last confirmation, not the moment we
	// asked. Stamping time.Now() here would have made every answer look fresh
	// regardless of how old the underlying data was.
	resolvedAt := resp.ResolvedAt
	if resolvedAt.IsZero() {
		resolvedAt = time.Now()
	}

	answer := &resolver.Resolution{
		Original:    reference,
		Hash:        resp.Hash,
		Algorithm:   resp.Algorithm,
		Canonical:   reference + "@" + resp.Hash,
		Source:      "platform:" + resp.Source,
		ResolvedAt:  resolvedAt,
		Notices:     resp.Notices,
		PublishedAt: resp.PublishedAt,
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.freshness[reference] = freshnessInfo{
		stale:  resp.Stale,
		age:    time.Duration(resp.AgeSeconds) * time.Second,
		answer: answer,
	}
	return answer, nil
}

// Answered is what the platform said about reference, nil if it was not asked or
// gave no answer.
func (r *Resolver) Answered(reference string) *resolver.Resolution {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.freshness[reference].answer
}
