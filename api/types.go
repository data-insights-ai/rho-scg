package api

import (
	"encoding/json"
	"time"
)

// ResolveResponse is the platform's response for a resolution request.
type ResolveResponse struct {
	Ecosystem string `json:"ecosystem"`
	Reference string `json:"reference"`
	Hash      string `json:"hash"`
	Algorithm string `json:"algorithm"`
	Source    string `json:"source"`

	// ResolvedAt is when the platform last re-checked this reference against
	// its registry — not when the digest was first recorded. Without it the
	// CLI cannot tell a digest confirmed a minute ago from one confirmed six
	// months ago, and "no drift detected" means nothing.
	ResolvedAt time.Time `json:"resolved_at,omitzero"`

	// FirstSeenAt is when this digest first appeared for the reference.
	FirstSeenAt time.Time `json:"first_seen_at,omitzero"`

	// Stale reports that the platform's own confirmation is older than the
	// freshness budget for this ecosystem. A stale answer is not a verified
	// answer, and the CLI must not report it as one.
	Stale bool `json:"stale"`

	// AgeSeconds is the age of the last confirmation.
	AgeSeconds int64 `json:"age_seconds,omitempty"`

	// FreshnessBudgetSeconds is the budget Stale was computed against.
	FreshnessBudgetSeconds int64 `json:"freshness_budget_seconds"`

	// PublishedAt is when the version was published, where the platform asked.
	PublishedAt time.Time `json:"published_at,omitzero"`

	// Notices are what is unusual about how the version was published. They are
	// a reason to look, not a finding: the digest may well be the right one.
	Notices []Notice `json:"notices,omitempty"`
}

// Notice is one unusual thing about a published version.
type Notice struct {
	// Kind is one of the Notice constants, or one a newer platform added.
	Kind string `json:"kind"`
	// Detail says it in words.
	Detail string `json:"detail"`
}

// The kinds of notices.
const (
	NoticeRecent            = "recent"             // published within the last three days
	NoticeNewPublisher      = "new_publisher"      // by somebody who published no earlier version
	NoticeProvenanceLost    = "provenance_lost"    // by hand, where earlier versions came from CI
	NoticeInstallScript     = "install_script"     // runs a script at install, no earlier version did
	NoticeNewDependency     = "new_dependency"     // brings a package that is itself only days old
	NoticePublisherBurst    = "publisher_burst"    // the same account published for several projects at the same time
	NoticeOffBranch         = "off_branch"         // a commit on no branch, where earlier versions were on one
	NoticeUnsigned          = "unsigned"           // without the registry's signature
	NoticeFileAdded         = "file_added"         // a file was added after the release
	NoticeYanked            = "yanked"             // withdrawn by its maintainers
	NoticeOtherSource       = "other_source"       // built from another repository than the version before it
	NoticeProvenanceInvalid = "provenance_invalid" // its proof of where it was built does not hold
)

// BatchRef names one reference to resolve.
type BatchRef struct {
	Ecosystem string `json:"ecosystem"`
	Reference string `json:"reference"`
}

// BatchItem is one answer of POST /v1/resolve/batch: the resolution, or
// why there is none.
type BatchItem struct {
	ResolveResponse
	Error string `json:"error,omitempty"`
	// Code is CodeNotFound if the registry does not have the reference, as
	// opposed to one it could not be asked about.
	Code string `json:"code,omitempty"`
}

// CodeNotFound is the code of an answer about something that does not exist.
const CodeNotFound = "not_found"

// ProfileResponse is the platform's response for a profile request.
type ProfileResponse struct {
	Tool             string          `json:"tool"`
	RiskTier         int             `json:"risk_tier"`
	RequiredSecrets  []string        `json:"required_secrets,omitempty"`
	ForbiddenSecrets []ForbiddenSpec `json:"forbidden_patterns,omitempty"`
	// Source says what answered: "seed", "seed+override" or "override";
	// Organization is set when the caller's own override applied.
	Source       string `json:"source,omitempty"`
	Organization string `json:"organization,omitempty"`
}

// ForbiddenSpec describes a forbidden secret pattern.
type ForbiddenSpec struct {
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
}

// SignResponse is the platform's response for a signing request.
type SignResponse struct {
	Algorithm string `json:"algorithm"`
	// KeyID identifies which platform key produced the signature, so a key
	// rotation does not orphan previously issued signatures.
	KeyID     string `json:"key_id"`
	Value     string `json:"value"`
	PublicKey string `json:"public_key"`
}

// IntelEvent is a threat-intelligence event from /v1/intel/recent
// (a drift or burst signal detected by the platform).
type IntelEvent struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`     // "drift", "burst", ...
	Severity  string         `json:"severity"` // "critical", "high", "medium", "low"
	Ecosystem string         `json:"ecosystem"`
	Tool      string         `json:"tool"`
	Summary   string         `json:"summary"`
	Details   map[string]any `json:"details,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}

// UnmarshalJSON also reads timestamp_ms, as the feed of watched tools writes it.
func (e *IntelEvent) UnmarshalJSON(data []byte) error {
	type plain IntelEvent
	v := struct {
		*plain
		TimestampMs int64 `json:"timestamp_ms"`
	}{plain: (*plain)(e)}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	if e.Timestamp.IsZero() && v.TimestampMs > 0 {
		e.Timestamp = time.UnixMilli(v.TimestampMs)
	}
	return nil
}

// LockfileResponse is the platform's answer to a lockfile upload.
type LockfileResponse struct {
	OK           bool   `json:"ok"`
	Repo         string `json:"repo"`
	ToolsWatched int    `json:"tools_watched"`
	Added        int    `json:"added"`
	Removed      int    `json:"removed"`
	ReposWatched int    `json:"repos_watched"`
	// Failed counts tools that could not be registered: they never get an alert,
	// so whoever uploads has to know.
	Failed int `json:"failed"`
}

// WatchesResponse lists what an organization watches.
type WatchesResponse struct {
	Organization string        `json:"organization"`
	Repos        []RepoSummary `json:"repos"`
	Watches      []WatchEntry  `json:"watches"`
	Total        int           `json:"total"`
	RepoLimit    int           `json:"repo_limit"`
}

// RepoSummary is one watched repository.
type RepoSummary struct {
	Repo      string    `json:"repo"`
	Tools     int       `json:"tools"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WatchEntry is one watched tool.
type WatchEntry struct {
	Repo      string    `json:"repo"`
	Ecosystem string    `json:"ecosystem"`
	Reference string    `json:"reference"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

// OrgIntelEvent is an event of the organization's private feed.
type OrgIntelEvent struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Severity  string         `json:"severity"`
	Ecosystem string         `json:"ecosystem"`
	Tool      string         `json:"tool"`
	Repos     []string       `json:"repos"`
	Summary   string         `json:"summary"`
	OldHash   string         `json:"old_hash"`
	NewHash   string         `json:"new_hash"`
	Details   map[string]any `json:"details,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}

// RecordResponse is the platform's answer to a report of a check. The envelope
// is a record.Envelope.
type RecordResponse struct {
	ID         string          `json:"id"`
	RecordedAt time.Time       `json:"recorded_at"`
	Envelope   json.RawMessage `json:"envelope"`
}

// PolicyResponse is the policy of an organization. Text is empty if it has none.
type PolicyResponse struct {
	Text      string    `json:"text"`
	SHA256    string    `json:"sha256,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}
