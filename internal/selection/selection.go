// Package selection compares the dependencies a project declares with those its
// baseline records.
package selection

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
)

// Change is one difference between what the project declares now
// and what the reviewed baseline recorded.
type Change struct {
	// Kind is "added", "removed", "uncovered" for an added dependency that
	// cannot be recorded with a digest, "altered" for one whose lock file demands
	// another artifact than the recorded one, "moved" for one that belongs to
	// another registry now, or "unclear" for an entry of a lock file that could be a
	// private package.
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
	// Name is the private package an unclear entry is about, if it states one.
	Name string
}

// PrivateSource begins the source of an entry that was read from a private registry;
// its address follows.
const PrivateSource = "private:"

func (c Change) String() string {
	if c.Where != "" {
		return fmt.Sprintf("%s %s (%s) in %s", c.Kind, c.Reference, c.Ecosystem, c.Where)
	}
	return fmt.Sprintf("%s %s (%s)", c.Kind, c.Reference, c.Ecosystem)
}

// key is the canonical identity of a dependency: ecosystem and the
// reference as declared. Deduplicating by reference alone would merge two
// different dependencies that happen to share a name.
type key struct{ ecosystem, reference string }

// Compare reports what the project declares that the baseline does
// not record, and what the baseline records that the project no longer
// declares.
//
// This is the check the drift comparison cannot make. Drift asks whether a
// recorded entry still resolves to the same artifact; it iterates the
// baseline, so a dependency added after the baseline was written is invisible
// to it. A reviewed baseline only means something if it still describes the
// project in front of you.
func Compare(declared []*parser.WorkflowFile, lf *manifest.Lockfile) []Change {
	recorded := map[key]manifest.ToolEntry{}
	for _, p := range lf.Pipelines {
		for _, s := range p.Steps {
			for _, t := range s.Tools {
				recorded[key{t.Ecosystem, t.Reference}] = t
			}
		}
	}

	known := map[key]string{} // with the reason
	for _, p := range lf.Pipelines {
		for _, n := range p.NotCovered {
			known[key{n.Ecosystem, n.Declaration}] = n.Reason
		}
	}

	var changes []Change
	if lf.Version >= 2 { // before, a baseline did not say what it left out
		MoveUnprovable(declared, func(tool parser.ToolRef, declaration string) (hash, reason string) {
			if entry, ok := recorded[key{tool.Ecosystem, tool.Reference}]; ok {
				return entry.Hash, ""
			}
			return "", known[key{tool.Ecosystem, declaration}]
		})
		for _, wf := range declared {
			for _, u := range wf.Unsupported {
				key := key{u.Ecosystem, u.Raw}
				if _, ok := known[key]; !ok {
					known[key] = u.Reason
					changes = append(changes, Change{Kind: "uncovered", Ecosystem: u.Ecosystem, Reference: u.Raw, Where: wf.Path, Reason: u.Reason})
				}
			}
		}
	}
	current := map[key]string{}
	for _, wf := range declared {
		for _, tool := range wf.Tools {
			key := key{tool.Ecosystem, tool.Reference}
			if _, seen := current[key]; !seen {
				current[key] = wf.Path
			}
		}
	}
	altered := map[key]bool{}
	for _, wf := range declared {
		for _, tool := range wf.Tools {
			key := key{tool.Ecosystem, tool.Reference}
			if entry, ok := recorded[key]; ok && !altered[key] && OtherArtifact(tool.Integrity, entry.Hash) {
				altered[key] = true
				reason := "the lock file demands a file with another digest than the published one"
				if registry, private := strings.CutPrefix(entry.Source, PrivateSource); private {
					reason = "the lock file demands a file with another digest than the one in " + registry + ": a public package of the same name may have taken its place"
				}
				changes = append(changes, Change{
					Kind: "altered", Ecosystem: tool.Ecosystem, Reference: tool.Reference, Where: wf.Path,
					Reason: reason,
				})
			}
		}
	}
	for key, where := range current {
		if _, ok := recorded[key]; !ok {
			changes = append(changes, Change{
				Kind: "added", Ecosystem: key.ecosystem, Reference: key.reference, Where: where,
			})
		}
	}
	for key := range recorded {
		if _, ok := current[key]; !ok {
			changes = append(changes, Change{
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

// OtherArtifact reports whether an npm integrity accepts a file other than the
// one with the published digest.
func OtherArtifact(integrity, published string) bool {
	known := parser.SHA512Digests(published)
	return len(known) > 0 && slices.ContainsFunc(parser.SHA512Digests(integrity), func(digest string) bool {
		return !slices.Contains(known, digest)
	})
}

// MoveUnprovable moves npm packages without a published file to compare with to
// what is not covered: those published has a reason for, and those from another
// address than the registry's that are so old that npm published no sha512.
func MoveUnprovable(files []*parser.WorkflowFile, published func(tool parser.ToolRef, declaration string) (hash, reason string)) {
	for _, wf := range files {
		wf.Tools = slices.DeleteFunc(wf.Tools, func(t parser.ToolRef) bool {
			if t.Ecosystem != "npm" {
				return false
			}
			raw := t.Reference + " " + cmp.Or(t.Integrity, "without a digest")
			if t.Address != "" {
				raw = t.Reference + " " + t.Integrity + " from " + t.Address
			}
			hash, reason := published(t, raw)
			if reason == "" && t.Address != "" && hash != "" && len(parser.SHA512Digests(hash)) == 0 {
				reason = "npm published no sha512 of this version, so the file from this address cannot be compared"
			}
			if reason == "" {
				return false
			}
			wf.Unsupported = append(wf.Unsupported, parser.UnsupportedRef{Ecosystem: t.Ecosystem, Raw: raw, Reason: reason})
			return true
		})
	}
}
