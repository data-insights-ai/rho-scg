// Package testutil holds stand-ins for the platform. Only tests import it.
package testutil

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/resolver"
)

// Lockfile builds a lockfile in which the same references appear across
// several steps, which is what a real workflow produces.
func Lockfile(entries ...manifest.ToolEntry) *manifest.Lockfile {
	steps := make([]manifest.StepEntry, 0, len(entries))
	for i, e := range entries {
		steps = append(steps, manifest.StepEntry{
			Name:  "step",
			Order: i,
			Tools: []manifest.ToolEntry{e},
		})
	}
	return &manifest.Lockfile{
		Version:   manifest.CurrentVersion,
		Pipelines: []manifest.PipelineEntry{{Path: "ci.yml", Type: "github_actions", Steps: steps}},
	}
}

// CountingResolver records how many times the network was actually touched.
type CountingResolver struct {
	Calls atomic.Int32
	Hash  string
	Stale bool
	Age   time.Duration
	Err   error
}

func (r *CountingResolver) Ecosystem() api.Ecosystem { return api.EcoGitHubAction }

func (r *CountingResolver) Resolve(_ context.Context, ref string) (*resolver.Resolution, error) {
	r.Calls.Add(1)
	if r.Err != nil {
		return nil, r.Err
	}
	return &resolver.Resolution{Original: ref, Hash: r.Hash, Algorithm: "sha1", Source: "test"}, nil
}

func (r *CountingResolver) Freshness(string) (bool, time.Duration) { return r.Stale, r.Age }

// DriftResolver returns a different hash for one specific tool to simulate hijack.
type DriftResolver struct {
	Original *MockResolver
	Hijacked string
	FakeHash string
}

func (r *DriftResolver) Resolve(ctx context.Context, reference string) (*resolver.Resolution, error) {
	if reference == r.Hijacked {
		return &resolver.Resolution{
			Original:   reference,
			Hash:       r.FakeHash,
			Algorithm:  "sha256",
			Source:     "mock-hijacked",
			ResolvedAt: time.Now(),
		}, nil
	}
	return r.Original.Resolve(ctx, reference)
}

func (r *DriftResolver) Ecosystem() api.Ecosystem {
	return api.EcoGitHubAction
}

// MockResolver returns canned resolutions for testing without network calls.
type MockResolver struct {
	Resolutions map[string]*resolver.Resolution
}

func NewMockResolver() *MockResolver {
	now := time.Date(2026, 3, 28, 10, 0, 0, 0, time.UTC)
	return &MockResolver{
		Resolutions: map[string]*resolver.Resolution{
			"actions/checkout@v4": {
				Original:   "actions/checkout@v4",
				Hash:       "b4ffde65f46336ab88eb53be808477a3936bae11",
				Algorithm:  "sha256",
				Canonical:  "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11",
				Source:     "mock",
				ResolvedAt: now,
			},
			"actions/setup-go@v5": {
				Original:   "actions/setup-go@v5",
				Hash:       "0aaccfd150a27a34a12cf405e5a1e58deff3170e",
				Algorithm:  "sha256",
				Canonical:  "actions/setup-go@0aaccfd150a27a34a12cf405e5a1e58deff3170e",
				Source:     "mock",
				ResolvedAt: now,
			},
			"aquasecurity/trivy-action@v1": {
				Original:   "aquasecurity/trivy-action@v1",
				Hash:       "57a97c7e7821a5776cebc9bb87c984fa69cba8f1",
				Algorithm:  "sha256",
				Canonical:  "aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1",
				Source:     "mock",
				ResolvedAt: now,
			},
			"docker/build-push-action@v5": {
				Original:   "docker/build-push-action@v5",
				Hash:       "2cdde995de11925a030ce8070c7d3a6e9e37440d",
				Algorithm:  "sha256",
				Canonical:  "docker/build-push-action@2cdde995de11925a030ce8070c7d3a6e9e37440d",
				Source:     "mock",
				ResolvedAt: now,
			},
		},
	}
}

func (m *MockResolver) Resolve(_ context.Context, reference string) (*resolver.Resolution, error) {
	r, ok := m.Resolutions[reference]
	if !ok {
		return nil, fmt.Errorf("mock: unknown reference %q", reference)
	}
	return r, nil
}

func (m *MockResolver) Ecosystem() api.Ecosystem {
	return api.EcoGitHubAction
}

func TestdataDir() string {
	return filepath.Join("..", "..", "internal", "testutil", "testdata")
}

func TestdataMultiDir() string {
	return filepath.Join("..", "..", "internal", "testutil", "testdata_multi")
}

// NewMultiMockResolvers returns mock resolvers for all ecosystems used in testdata_multi.
func NewMultiMockResolvers() map[api.Ecosystem]resolver.Resolver {
	now := time.Date(2026, 3, 28, 10, 0, 0, 0, time.UTC)
	ghMock := NewMockResolver()

	npmMock := &MockResolver{
		Resolutions: map[string]*resolver.Resolution{
			"ms@2.1.3": {
				Original: "ms@2.1.3", Hash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
				Algorithm: "sha512", Source: "mock", ResolvedAt: now,
			},
			"uuid@13.0.1": {
				Original: "uuid@13.0.1", Hash: "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3",
				Algorithm: "sha512", Source: "mock", ResolvedAt: now,
			},
		},
	}

	pypiMock := &MockResolver{
		Resolutions: map[string]*resolver.Resolution{
			"httpx@0.28.1": {
				Original: "httpx@0.28.1", Hash: "1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d",
				Algorithm: "sha256", Source: "mock", ResolvedAt: now,
			},
			"boto3@1.34.0": {
				Original: "boto3@1.34.0", Hash: "6f5e4d3c2b1a6f5e4d3c2b1a6f5e4d3c",
				Algorithm: "sha256", Source: "mock", ResolvedAt: now,
			},
			"click@8.1.8": {
				Original: "click@8.1.8", Hash: "aabbccddaabbccddaabbccddaabbccdd",
				Algorithm: "sha256", Source: "mock", ResolvedAt: now,
			},
		},
	}

	return map[api.Ecosystem]resolver.Resolver{
		api.EcoGitHubAction: ghMock,
		api.EcoNPM:          npmMock,
		api.EcoPyPI:         pypiMock,
	}
}
