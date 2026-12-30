// Package platform provides the client for the SCG Platform API.
// The platform provides pre-computed hashes, curated security profiles,
// drift alerts, and temporal history — available with a subscription.
package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/config"
)

// Sentinel errors. Callers must be able to branch on why a call failed: a rate
// limit is worth retrying and reporting as an operational problem, a bad key
// needs the user to act, and a missing tool is a finding. The previous client
// returned bare fmt.Errorf strings, so the only way to tell these apart was
// substring matching on an error message.
var (
	// ErrNotConfigured indicates no platform API key is set.
	ErrNotConfigured = errors.New("SCG platform not configured: set SCG_API_KEY for access to pre-computed hashes and curated profiles")
	// ErrUnauthorized means the API key was rejected.
	ErrUnauthorized = errors.New("the platform refused the credential")
	// ErrRateLimited means the caller is over its request budget.
	ErrRateLimited = errors.New("platform rate limit exceeded")
	// ErrNotFound means the platform has no record of the reference.
	ErrNotFound = errors.New("not found in the platform database")
	// ErrNoPackage means the public registry does not have it.
	ErrNoPackage = fmt.Errorf("%w: the registry does not have it", ErrNotFound)
	// ErrUnavailable means the platform could not answer — a network failure or
	// a 5xx. Distinct from every other error because it says nothing about the
	// supply chain, only about the service.
	ErrUnavailable = errors.New("platform unavailable")
	// ErrPrivate means the platform was not asked about a private package.
	ErrPrivate = errors.New("declared private, so the platform was not asked about it")
)

const (
	maxResponseBytes = 10 * 1024 * 1024 // 10MB
	cacheTTL         = 5 * time.Minute

	defaultMaxRetries   = 3
	defaultRetryBackoff = 500 * time.Millisecond
	// maxRetryAfter is how long a request waits because the platform says so.
	maxRetryAfter = 30 * time.Second

	defaultTimeout = 30 * time.Second
)

// Client is the SCG Platform API client.
type Client struct {
	baseURL    string
	apiKey     string
	workflow   *Workflow
	unproven   bool // an organization was named, without a token for it
	httpClient *http.Client

	// MaxRetries bounds retry attempts for transient failures.
	MaxRetries int
	// RetryBackoff is the base delay between attempts; it doubles each time.
	RetryBackoff time.Duration

	// Private names the packages the platform must not hear of, if set. Callers leave
	// them out; whoever forgets gets ErrPrivate.
	Private func(ecosystem, reference string) bool

	// In-memory cache (5 min TTL).
	mu    sync.RWMutex
	cache map[string]*cacheEntry
}

type cacheEntry struct {
	data      any
	expiresAt time.Time
}

// NewClient creates a new Platform API client.
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL:      strings.TrimRight(baseURL, "/"),
		apiKey:       apiKey,
		httpClient:   &http.Client{Timeout: defaultTimeout},
		MaxRetries:   defaultMaxRetries,
		RetryBackoff: defaultRetryBackoff,
		cache:        make(map[string]*cacheEntry),
	}
}

// IsConfigured reports whether requests act for an organization.
func (c *Client) IsConfigured() bool { return c.apiKey != "" || c.workflow != nil }

// BaseURL returns the configured platform endpoint.
func (c *Client) BaseURL() string { return c.baseURL }

// checkTransport refuses to send an API key or token over an unencrypted connection.
// Loopback is exempt so the platform can be run locally during development.
func (c *Client) checkTransport() error {
	if !c.IsConfigured() {
		return nil
	}
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return fmt.Errorf("invalid platform URL %q: %w", c.baseURL, err)
	}
	if u.Scheme == "https" || isLoopback(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("refusing to send the API key to %q over %s: use https", c.baseURL, u.Scheme)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) checkPublic(ecosystem, reference string) error {
	if c.Private != nil && c.Private(ecosystem, reference) {
		return ErrPrivate
	}
	return nil
}

// Resolve fetches a pre-computed resolution from the platform.
func (c *Client) Resolve(ctx context.Context, ecosystem, reference string) (*api.ResolveResponse, error) {
	if err := c.checkPublic(ecosystem, reference); err != nil {
		return nil, err
	}
	cacheKey := "resolve:" + ecosystem + ":" + reference
	if cached, ok := getCache[*api.ResolveResponse](c, cacheKey); ok {
		return cached, nil
	}

	path := fmt.Sprintf("/v1/resolve/%s/%s", url.PathEscape(ecosystem), url.PathEscape(reference))
	var resp api.ResolveResponse
	if err := c.get(ctx, path, &resp); err != nil {
		return nil, err
	}

	c.setCache(cacheKey, &resp)
	return &resp, nil
}

// Newest is the version a package manager installs when it is told none. On npm
// name may carry a tag, as in react@next.
func (c *Client) Newest(ctx context.Context, ecosystem, name string) (string, error) {
	if err := c.checkPublic(ecosystem, name); err != nil {
		return "", err
	}
	var resp struct {
		Version string `json:"version"`
	}
	if err := c.get(ctx, "/v1/newest/"+url.PathEscape(ecosystem)+"/"+url.PathEscape(name), &resp); err != nil {
		return "", err
	}
	if resp.Version == "" {
		return "", errors.New("the platform named no version")
	}
	return resp.Version, nil
}

// ResolveBatch resolves many references in one request, which is one
// request against the caller's rate limit, and primes the cache so the
// per-reference Resolve calls that follow cost nothing. An older platform
// without the endpoint answers 404 and the caller falls back to one
// request per reference.
func (c *Client) ResolveBatch(ctx context.Context, refs []api.BatchRef) ([]api.BatchItem, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	for _, ref := range refs {
		if err := c.checkPublic(ref.Ecosystem, ref.Reference); err != nil {
			return nil, err
		}
	}
	var items []api.BatchItem
	for len(refs) > 0 {
		n, bytes := 0, 0
		for n < len(refs) && n < maxBatchRefs && bytes < maxBatchBytes {
			bytes += len(refs[n].Ecosystem) + len(refs[n].Reference) + 40
			n++
		}
		body, err := json.Marshal(map[string]any{"refs": refs[:n]})
		if err != nil {
			return items, err
		}
		refs = refs[n:]
		var out struct {
			Results []api.BatchItem `json:"results"`
		}
		if err := c.post(ctx, "/v1/resolve/batch", body, &out); err != nil {
			return items, err
		}
		for _, item := range out.Results {
			if item.Error == "" && item.Hash != "" {
				c.setCache("resolve:"+item.Ecosystem+":"+item.Reference, &item.ResolveResponse)
			}
		}
		items = append(items, out.Results...)
	}
	return items, nil
}

// What the platform takes in one batch: 500 references, 256 KB.
const (
	maxBatchRefs  = 500
	maxBatchBytes = 200 << 10
)

// FetchProfile fetches the security profile that applies: the one of the
// organization if it has written its own, else the curated one.
func (c *Client) FetchProfile(ctx context.Context, ecosystem, reference string) (*api.ProfileResponse, error) {
	if c.unproven {
		return nil, ErrNoWorkflowToken
	}
	if err := c.checkPublic(ecosystem, reference); err != nil {
		return nil, err
	}
	cacheKey := "profile:" + ecosystem + ":" + reference
	if cached, ok := getCache[*api.ProfileResponse](c, cacheKey); ok {
		return cached, nil
	}

	path := fmt.Sprintf("/v1/profile/%s/%s", url.PathEscape(ecosystem), url.PathEscape(reference))
	var resp api.ProfileResponse
	if err := c.get(ctx, path, &resp); err != nil {
		return nil, err
	}

	c.setCache(cacheKey, &resp)
	return &resp, nil
}

// Sign sends content to the platform for signing with its persistent key.
func (c *Client) Sign(ctx context.Context, data []byte) (*api.SignResponse, error) {
	var resp api.SignResponse
	if err := c.post(ctx, "/v1/sign", data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// RecentIntel fetches recent threat-intel events from the platform. The
// /v1/intel/recent feed is public, so no API key is required.
func (c *Client) RecentIntel(ctx context.Context, limit int) ([]api.IntelEvent, error) {
	path := fmt.Sprintf("/v1/intel/recent?limit=%d", limit)
	var events []api.IntelEvent
	if err := c.get(ctx, path, &events); err != nil {
		return nil, err
	}
	return events, nil
}

// get performs an authenticated GET request and decodes the JSON response.
func (c *Client) get(ctx context.Context, path string, dst any) error {
	return c.do(ctx, http.MethodGet, path, nil, dst)
}

// post performs an authenticated POST request with a JSON body.
func (c *Client) post(ctx context.Context, path string, body []byte, dst any) error {
	return c.do(ctx, http.MethodPost, path, body, dst)
}

// do issues a request, retrying transient failures with exponential backoff.
//
// Only transient conditions are retried: network errors, 5xx, and 429. A 401 or
// a 404 will not change on the next attempt, and retrying a 429 without
// honouring the server's Retry-After just spends the remaining budget faster.
func (c *Client) do(ctx context.Context, method, path string, body []byte, dst any) error {
	if err := c.checkTransport(); err != nil {
		return err
	}

	attempts := c.MaxRetries
	if attempts < 1 {
		attempts = 1
	}
	backoff := c.RetryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 {
			wait := backoff << (attempt - 1)
			if hinted := retryAfterHint(lastErr); hinted > maxRetryAfter {
				return lastErr // an hourly budget is spent; say so now
			} else if hinted >= 0 {
				wait = hinted
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}

		err := c.attempt(ctx, method, path, body, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable(err) {
			return err
		}
	}
	return lastErr
}

// attempt performs exactly one request.
func (c *Client) attempt(ctx context.Context, method, path string, body []byte, dst any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	if err := c.authorize(req); err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "scg/"+config.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer func() {
		// Drain before closing so the connection can be reused; a body left
		// unread forces a new TCP handshake for every request.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
	}()

	err = statusError(resp)
	if errors.Is(err, ErrUnauthorized) && req.Header.Get(organizationHeader) != "" {
		return fmt.Errorf("%w: it refused the token of this workflow for the organization %q; an administrator has to allow this repository on the account page, under API keys", ErrUnauthorized, c.workflow.organization)
	}
	if err != nil {
		return err
	}

	if resp.StatusCode == http.StatusNoContent || dst == nil {
		return nil
	}
	lr := io.LimitReader(resp.Body, maxResponseBytes)
	if err := json.NewDecoder(lr).Decode(dst); err != nil {
		return fmt.Errorf("decode platform response: %w", err)
	}
	return nil
}

// statusError maps an HTTP status onto a sentinel error.
func statusError(resp *http.Response) error {
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusPaymentRequired:
		return entitlementErrorFrom(resp)
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return &rateLimitError{retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
	case resp.StatusCode == http.StatusNotFound:
		var body struct {
			Code string `json:"code"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&body) == nil && body.Code == api.CodeNotFound {
			return ErrNoPackage
		}
		return ErrNotFound
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	case resp.StatusCode >= 500:
		return fmt.Errorf("%w: platform returned %d", ErrUnavailable, resp.StatusCode)
	default:
		var body struct {
			Error string `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&body) == nil && body.Error != "" {
			return fmt.Errorf("platform returned %d: %s", resp.StatusCode, body.Error)
		}
		return fmt.Errorf("platform returned %d", resp.StatusCode)
	}
}

// rateLimitError carries the server's backoff hint alongside ErrRateLimited.
type rateLimitError struct{ retryAfter time.Duration }

func (e *rateLimitError) Error() string {
	if e.retryAfter > 0 {
		return fmt.Sprintf("%s, retry after %s", ErrRateLimited, e.retryAfter)
	}
	return ErrRateLimited.Error()
}
func (e *rateLimitError) Unwrap() error { return ErrRateLimited }

// parseRetryAfter reads a Retry-After header expressed in seconds. A present
// but zero value is meaningful ("retry now") and must be distinguishable from
// an absent header, so callers use retryAfterHint's -1 sentinel.
func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return -1
	}
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs < 0 {
		return -1
	}
	return time.Duration(secs) * time.Second
}

// retryAfterHint returns the server's requested delay, or -1 if it gave none.
func retryAfterHint(err error) time.Duration {
	var rle *rateLimitError
	if errors.As(err, &rle) {
		return rle.retryAfter
	}
	return -1
}

// retryable reports whether another attempt could plausibly succeed.
func retryable(err error) bool {
	return errors.Is(err, ErrUnavailable) || errors.Is(err, ErrRateLimited)
}

// Cache helpers.

// getCache reads a typed value from the cache. The type parameter replaces an
// unchecked type assertion that would have panicked on a key collision.
func getCache[T any](c *Client, key string) (T, bool) {
	var zero T
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.cache[key]
	if !ok || time.Now().After(entry.expiresAt) {
		return zero, false
	}
	v, ok := entry.data.(T)
	if !ok {
		return zero, false
	}
	return v, true
}

func (c *Client) setCache(key string, data any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Evict expired entries opportunistically. The map previously grew without
	// bound; harmless for a one-shot CLI run, not for a long-lived process.
	now := time.Now()
	if len(c.cache) > 512 {
		for k, e := range c.cache {
			if now.After(e.expiresAt) {
				delete(c.cache, k)
			}
		}
	}
	c.cache[key] = &cacheEntry{data: data, expiresAt: now.Add(cacheTTL)}
}

// ErrNotEntitled reports that the organization's plan does not include what
// was asked for (HTTP 402). The error names the feature and the plan.
var ErrNotEntitled = errors.New("not included in your plan")

type entitlementError struct {
	message      string
	feature      string
	requiredPlan string
}

func (e *entitlementError) Error() string {
	if e.message == "" {
		return ErrNotEntitled.Error()
	}
	return e.message + " (see https://scg.data-insights.ai/#pricing)"
}

func (e *entitlementError) Unwrap() error { return ErrNotEntitled }

// entitlementErrorFrom reads the platform's 402 body: {"error","feature","required_plan"}.
func entitlementErrorFrom(resp *http.Response) error {
	var body struct {
		Error        string `json:"error"`
		Feature      string `json:"feature"`
		RequiredPlan string `json:"required_plan"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body)
	return &entitlementError{message: body.Error, feature: body.Feature, requiredPlan: body.RequiredPlan}
}

// UploadLockfile registers the lockfile's tools as watched for repo: the
// platform replaces the repository's watch set and alerts on drift.
func (c *Client) UploadLockfile(ctx context.Context, lockfileJSON []byte, repo string) (*api.LockfileResponse, error) {
	if !c.IsConfigured() {
		return nil, ErrNotConfigured
	}
	path := "/v1/lockfile"
	if repo != "" {
		path += "?repo=" + url.QueryEscape(repo)
	}
	var resp api.LockfileResponse
	if err := c.post(ctx, path, lockfileJSON, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ListWatches lists what the organization watches, all repositories or one.
func (c *Client) ListWatches(ctx context.Context, repo string) (*api.WatchesResponse, error) {
	if !c.IsConfigured() {
		return nil, ErrNotConfigured
	}
	path := "/v1/watches"
	if repo != "" {
		path += "?repo=" + url.QueryEscape(repo)
	}
	var resp api.WatchesResponse
	if err := c.get(ctx, path, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Unwatch stops watching a repository (ecosystem and reference empty) or
// one tool; empty selectors are wildcards.
func (c *Client) Unwatch(ctx context.Context, repo, ecosystem, reference string) error {
	if !c.IsConfigured() {
		return ErrNotConfigured
	}
	q := url.Values{}
	if repo != "" {
		q.Set("repo", repo)
	}
	if ecosystem != "" {
		q.Set("ecosystem", ecosystem)
	}
	if reference != "" {
		q.Set("reference", reference)
	}
	var ignored struct{}
	return c.do(ctx, http.MethodDelete, "/v1/watches?"+q.Encode(), nil, &ignored)
}

// WatchedIntel is the organization's view of the shared feed: events on
// the tools it watches.
func (c *Client) WatchedIntel(ctx context.Context, limit int) ([]api.IntelEvent, error) {
	if !c.IsConfigured() {
		return nil, ErrNotConfigured
	}
	var events []api.IntelEvent
	if err := c.get(ctx, fmt.Sprintf("/v1/intel?limit=%d", limit), &events); err != nil {
		return nil, err
	}
	return events, nil
}

// PrivateIntel is the organization's own feed (Enterprise): drift on its
// watched tools with the repositories concerned, drift its checks found,
// failed webhook deliveries.
func (c *Client) PrivateIntel(ctx context.Context, limit int) ([]api.OrgIntelEvent, error) {
	if !c.IsConfigured() {
		return nil, ErrNotConfigured
	}
	var events []api.OrgIntelEvent
	if err := c.get(ctx, fmt.Sprintf("/v1/intel/private?limit=%d", limit), &events); err != nil {
		return nil, err
	}
	return events, nil
}

// PrivateIntelSTIX fetches the private feed as a STIX 2.1 bundle, raw.
func (c *Client) PrivateIntelSTIX(ctx context.Context, limit int) (json.RawMessage, error) {
	if !c.IsConfigured() {
		return nil, ErrNotConfigured
	}
	var raw json.RawMessage
	if err := c.get(ctx, fmt.Sprintf("/v1/intel/private/stix?limit=%d", limit), &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// OrganizationPolicy is the text of the organization's policy, empty if it has
// none. A platform that does not know the question has none either.
func (c *Client) OrganizationPolicy(ctx context.Context) (string, error) {
	if c.unproven {
		return "", ErrNoWorkflowToken
	}
	if !c.IsConfigured() {
		return "", ErrNotConfigured
	}
	const cacheKey = "policy" // for scg mcp, which runs for days
	if cached, ok := getCache[string](c, cacheKey); ok {
		return cached, nil
	}
	var resp api.PolicyResponse
	if err := c.get(ctx, "/v1/policy", &resp); err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	c.setCache(cacheKey, resp.Text)
	return resp.Text, nil
}

// MaxReportBytes is the largest report of a check that is sent: the answer
// repeats it in base64 and has to stay below maxResponseBytes.
const MaxReportBytes = 6 << 20

// ErrTooLarge means the platform does not take a request of that size.
var ErrTooLarge = errors.New("too large for the platform")

// Record has a check recorded; report is a record.Report.
func (c *Client) Record(ctx context.Context, report []byte) (*api.RecordResponse, error) {
	if !c.IsConfigured() {
		return nil, ErrNotConfigured
	}
	if len(report) > MaxReportBytes {
		return nil, ErrTooLarge
	}
	var resp api.RecordResponse
	if err := c.post(ctx, "/v1/records", report, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
