// Package config defines the SCG configuration model.
package config

import (
	"os"
	"strings"
)

// Version is the build. main sets it; requests and reports name it.
var Version = "dev"

// SCGConfig holds all SCG configuration values.
type SCGConfig struct {
	// PlatformAPIKey for higher rate limits (optional, 15/hr without).
	PlatformAPIKey string

	// Organization is whom a GitHub workflow acts for without a key.
	Organization string

	// PlatformBaseURL is the SCG platform API endpoint.
	PlatformBaseURL string

	// LockfilePath is the path to the scg.lock file.
	LockfilePath string

	// WorkflowDir is the directory containing CI/CD workflow files.
	WorkflowDir string
}

// Load reads configuration from environment variables with sensible defaults.
// The API key comes from SCG_API_KEY, or else from the credentials `scg
// login` stored, when they were issued by the same platform and no organization
// is named.
func Load() *SCGConfig {
	baseURL := envOrDefault("SCG_PLATFORM_URL", "https://scg.data-insights.ai")
	apiKey := os.Getenv("SCG_API_KEY")
	organization := strings.TrimSpace(os.Getenv("SCG_ORGANIZATION"))
	if apiKey == "" && organization == "" {
		if creds, err := LoadCredentials(); err == nil && creds.APIKey != "" && (creds.PlatformURL == "" || SamePlatform(creds.PlatformURL, baseURL)) {
			apiKey = creds.APIKey
		}
	}
	return &SCGConfig{
		PlatformAPIKey:  apiKey,
		Organization:    organization,
		PlatformBaseURL: baseURL,
		LockfilePath:    envOrDefault("SCG_LOCKFILE", "scg.lock"),
		WorkflowDir:     envOrDefault("SCG_WORKFLOW_DIR", ".github/workflows"),
	}
}

// LegacyPlatformURL is where this CLI used to send everything. The API is
// now served from the site's own origin, and that host remains a permanent
// alias, because every binary released before the move has it compiled in.
const LegacyPlatformURL = "https://api.scg.data-insights.ai"

// SamePlatform reports whether two platform URLs name the same deployment.
//
// A key is only read from the credentials file when it was issued by the
// platform being addressed: a key sent to somebody else's platform is a
// key given away. That check was a string comparison, and changing the
// default URL would therefore have signed out everybody who had ever run
// `scg login` — their saved key names the old host, which is the same
// platform reached by a different name.
func SamePlatform(a, b string) bool {
	return CanonicalPlatform(a) == CanonicalPlatform(b)
}

// CanonicalPlatform is the address a platform calls itself by.
func CanonicalPlatform(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	if u == LegacyPlatformURL {
		return "https://scg.data-insights.ai"
	}
	return u
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
