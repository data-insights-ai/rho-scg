package main

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
)

// selectionChange is one difference between what the project declares now
// and what the reviewed baseline recorded.
type selectionChange struct {
	// Kind is "added", "removed", "uncovered" for an added dependency that
	// cannot be recorded with a digest, or "altered" for one whose lock file
	// demands another artifact than the recorded one.
	Kind string
	// Ecosystem and Reference are the identity, together. A reference alone
	// is not an identity: the same name can come from two ecosystems, and a
	// hash is the answer to a comparison, not the thing being compared.
	Ecosystem string
	Reference string
	// Where names the file that declares it, for an addition.
	Where string
	// Reason says why an uncovered one is.
	Reason string
}

func (c selectionChange) String() string {
	if c.Where != "" {
		return fmt.Sprintf("%s %s (%s) in %s", c.Kind, c.Reference, c.Ecosystem, c.Where)
	}
	return fmt.Sprintf("%s %s (%s)", c.Kind, c.Reference, c.Ecosystem)
}

// selectionKey is the canonical identity of a dependency: ecosystem and the
// reference as declared. Deduplicating by reference alone would merge two
// different dependencies that happen to share a name.
type selectionKey struct{ ecosystem, reference string }

// compareSelection reports what the project declares that the baseline does
// not record, and what the baseline records that the project no longer
// declares.
//
// This is the check the drift comparison cannot make. Drift asks whether a
// recorded entry still resolves to the same artifact; it iterates the
// baseline, so a dependency added after the baseline was written is invisible
// to it. A reviewed baseline only means something if it still describes the
// project in front of you.
func compareSelection(declared []*parser.WorkflowFile, lf *manifest.Lockfile) []selectionChange {
	current := map[selectionKey]string{}
	for _, wf := range declared {
		for _, tool := range wf.Tools {
			key := selectionKey{tool.Ecosystem, tool.Reference}
			if _, seen := current[key]; !seen {
				current[key] = wf.Path
			}
		}
	}

	recorded := map[selectionKey]string{}
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			for _, t := range s.Tools {
				recorded[selectionKey{t.Ecosystem, t.Reference}] = t.Hash
			}
		}
	}

	var changes []selectionChange
	if lf.Version >= 2 { // before, a baseline did not say what it left out
		known := map[selectionKey]bool{}
		for _, p := range lf.Pipelines {
			for _, n := range p.NotCovered {
				known[selectionKey{n.Ecosystem, n.Declaration}] = true
			}
		}
		for _, wf := range declared {
			for _, u := range wf.Unsupported {
				if key := (selectionKey{u.Ecosystem, u.Raw}); !known[key] {
					known[key] = true
					changes = append(changes, selectionChange{Kind: "uncovered", Ecosystem: u.Ecosystem, Reference: u.Raw, Where: wf.Path, Reason: u.Reason})
				}
			}
		}
	}
	altered := map[selectionKey]bool{}
	for _, wf := range declared {
		for _, tool := range wf.Tools {
			key := selectionKey{tool.Ecosystem, tool.Reference}
			if hash, ok := recorded[key]; ok && !altered[key] && otherArtifact(tool.Integrity, hash) {
				altered[key] = true
				changes = append(changes, selectionChange{
					Kind: "altered", Ecosystem: tool.Ecosystem, Reference: tool.Reference, Where: wf.Path,
					Reason: "the lock file demands a file with another digest than the published one",
				})
			}
		}
	}
	for key, where := range current {
		if _, ok := recorded[key]; !ok {
			changes = append(changes, selectionChange{
				Kind: "added", Ecosystem: key.ecosystem, Reference: key.reference, Where: where,
			})
		}
	}
	for key := range recorded {
		if _, ok := current[key]; !ok {
			changes = append(changes, selectionChange{
				Kind: "removed", Ecosystem: key.ecosystem, Reference: key.reference,
			})
		}
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Kind != changes[j].Kind {
			return changes[i].Kind < changes[j].Kind
		}
		if changes[i].Ecosystem != changes[j].Ecosystem {
			return changes[i].Ecosystem < changes[j].Ecosystem
		}
		return changes[i].Reference < changes[j].Reference
	})
	return changes
}

// otherArtifact reports whether an npm integrity accepts a file other than the
// one with the published digest. npm uses the strongest algorithm given and
// takes any of its digests, so each sha512 must be the published one.
func otherArtifact(integrity, published string) bool {
	if !strings.HasPrefix(published, "sha512-") {
		return false // a version published before npm had sha512
	}
	known := strings.Fields(published)
	for _, digest := range strings.Fields(integrity) {
		digest, _, _ = strings.Cut(digest, "?")
		if strings.HasPrefix(digest, "sha512-") && !slices.Contains(known, digest) {
			return true
		}
	}
	return false
}
