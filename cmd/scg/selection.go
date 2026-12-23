package main

import (
	"fmt"
	"slices"
	"sort"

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
	recorded := map[selectionKey]string{}
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			for _, t := range s.Tools {
				recorded[selectionKey{t.Ecosystem, t.Reference}] = t.Hash
			}
		}
	}

	known := map[selectionKey]bool{}
	for _, p := range lf.Pipelines {
		for _, n := range p.NotCovered {
			known[selectionKey{n.Ecosystem, n.Declaration}] = true
		}
	}

	var changes []selectionChange
	if lf.Version >= 2 { // before, a baseline did not say what it left out
		moveUnprovable(declared, func(tool parser.ToolRef, declaration string) (string, bool) {
			hash, ok := recorded[selectionKey{tool.Ecosystem, tool.Reference}]
			return hash, !ok && known[selectionKey{tool.Ecosystem, declaration}]
		})
		for _, wf := range declared {
			for _, u := range wf.Unsupported {
				if key := (selectionKey{u.Ecosystem, u.Raw}); !known[key] {
					known[key] = true
					changes = append(changes, selectionChange{Kind: "uncovered", Ecosystem: u.Ecosystem, Reference: u.Raw, Where: wf.Path, Reason: u.Reason})
				}
			}
		}
	}
	current := map[selectionKey]string{}
	for _, wf := range declared {
		for _, tool := range wf.Tools {
			key := selectionKey{tool.Ecosystem, tool.Reference}
			if _, seen := current[key]; !seen {
				current[key] = wf.Path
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
// one with the published digest.
func otherArtifact(integrity, published string) bool {
	known := parser.SHA512Digests(published)
	return len(known) > 0 && slices.ContainsFunc(parser.SHA512Digests(integrity), func(digest string) bool {
		return !slices.Contains(known, digest)
	})
}

// moveUnprovable moves npm packages from another address than the registry's to
// what is not covered: versions npm does not have, and those so old that npm
// published no sha512 to compare the lock file's with.
func moveUnprovable(files []*parser.WorkflowFile, published func(tool parser.ToolRef, declaration string) (hash string, private bool)) {
	for _, wf := range files {
		wf.Tools = slices.DeleteFunc(wf.Tools, func(t parser.ToolRef) bool {
			if t.Address == "" {
				return false
			}
			u := parser.UnsupportedRef{Ecosystem: t.Ecosystem, Raw: t.Reference + " " + t.Integrity + " from " + t.Address}
			switch hash, private := published(t, u.Raw); {
			case private:
				u.Reason = "npm does not have this version, so there is no published file to compare with"
			case hash != "" && len(parser.SHA512Digests(hash)) == 0:
				u.Reason = "npm published no sha512 of this version, so the file from this address cannot be compared"
			default:
				return false
			}
			wf.Unsupported = append(wf.Unsupported, u)
			return true
		})
	}
}
