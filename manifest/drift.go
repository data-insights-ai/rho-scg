package manifest

// Severity indicates the severity of a drift finding.
type Severity int

const (
	SevInfo     Severity = iota // digest unchanged, metadata updated
	SevWarning                  // new version available (expected)
	SevCritical                 // digest changed for same mutable ref (tag hijack!)
)

// String returns a human-readable severity label.
func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "INFO"
	case SevWarning:
		return "WARNING"
	case SevCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// DriftResult represents a single drift finding.
type DriftResult struct {
	// Ecosystem is the dependency ecosystem.
	Ecosystem string

	// Reference is the mutable reference that drifted.
	Reference string

	// LockedHash is the hash recorded in the lockfile.
	LockedHash string

	// LiveHash is the hash from live resolution.
	LiveHash string

	// Severity indicates how critical this drift is.
	Severity Severity

	// Detail is a human-readable description of the drift.
	Detail string
}
