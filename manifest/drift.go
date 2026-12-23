package manifest

// DriftResult is an entry whose reference now resolves to another digest.
type DriftResult struct {
	// Ecosystem is the dependency ecosystem.
	Ecosystem string

	// Reference is the mutable reference that drifted.
	Reference string

	// LockedHash is the hash recorded in the lockfile.
	LockedHash string

	// LiveHash is the hash from live resolution.
	LiveHash string

	// Detail is a human-readable description of the drift.
	Detail string
}
