package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/config"
)

const (
	// organizationHeader names the organization a workflow acts for.
	organizationHeader = "SCG-Organization"
	// workflowTokenFor is how long a token is used; GitHub's hold for five minutes.
	workflowTokenFor = 3 * time.Minute
)

// Workflow is a run on GitHub that proves itself with a token GitHub signs for
// it, so that no key has to be stored there.
type Workflow struct {
	organization, requestURL, requestToken string

	mu        sync.Mutex
	token     string
	fetchedAt time.Time
}

// GitHubWorkflow is the run this process belongs to, acting for organization; nil
// if GitHub gives the job no token, as without the permission id-token: write or
// for a pull request from a fork.
func GitHubWorkflow(organization string) *Workflow {
	w := &Workflow{
		organization: organization,
		requestURL:   os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), requestToken: os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
	}
	if organization == "" || w.requestURL == "" || w.requestToken == "" {
		return nil
	}
	return w
}

// ErrNoWorkflowToken means that an organization was named, but nothing proves that
// this run may act for it.
var ErrNoWorkflowToken = errors.New("SCG_ORGANIZATION is set, but GitHub gives this job no token: it needs the permission id-token: write, and pull requests from forks never get one")

// ActFor has the client prove itself as a workflow; an API key goes first. With a
// nil workflow it asks without an account, and what the organization decides, its
// policy and its profiles, is an error rather than silently left out.
func (c *Client) ActFor(w *Workflow) {
	if c.apiKey == "" {
		c.workflow, c.unproven = w, w == nil
	}
}

// authorize proves who asks, if anybody in particular does.
func (c *Client) authorize(req *http.Request) error {
	switch {
	case c.apiKey != "":
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	case c.workflow != nil:
		token, err := c.workflow.tokenFor(req.Context(), c.httpClient, config.CanonicalPlatform(c.baseURL))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set(organizationHeader, c.workflow.organization)
	}
	return nil
}

func (w *Workflow) tokenFor(ctx context.Context, client *http.Client, audience string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.token != "" && time.Since(w.fetchedAt) < workflowTokenFor {
		return w.token, nil
	}
	at, err := url.Parse(w.requestURL)
	if err != nil || at.Scheme != "https" && !isLoopback(at.Hostname()) {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL is no https address")
	}
	query := at.Query()
	query.Set("audience", audience)
	at.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+w.requestToken)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: GitHub gave no token for this run: %w", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct {
		Value string `json:"value"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: GitHub gave no token for this run: status %d", ErrUnavailable, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&answer); err != nil || strings.Count(answer.Value, ".") != 2 {
		return "", fmt.Errorf("%w: GitHub gave no token for this run", ErrUnavailable)
	}
	w.token, w.fetchedAt = answer.Value, time.Now()
	return w.token, nil
}
