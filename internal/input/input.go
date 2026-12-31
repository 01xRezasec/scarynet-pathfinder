package input

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func Load(path string) (model.Document, error) {
	var d model.Document

	b, err := os.ReadFile(path)
	if err != nil {
		return d, fmt.Errorf("read input: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("parse input JSON: %w", err)
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return d, fmt.Errorf("input must contain exactly one JSON document")
	}

	if d.Version != "1" {
		return d, fmt.Errorf("unsupported input version %q (expected 1)", d.Version)
	}
	if err := Validate(d); err != nil {
		return d, err
	}
	return d, nil
}

func Validate(d model.Document) error {
	if strings.TrimSpace(d.Engagement.Name) == "" {
		return fmt.Errorf("engagement.name is required")
	}

	ids := make(map[string]bool, len(d.Assets)+len(d.Identities))
	for _, a := range d.Assets {
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.Name) == "" || ids[a.ID] {
			return fmt.Errorf("assets require unique non-empty id and name")
		}
		if a.Criticality < 1 || a.Criticality > 5 {
			return fmt.Errorf("asset %q criticality must be 1..5", a.ID)
		}
		ids[a.ID] = true
	}
	for _, identity := range d.Identities {
		if strings.TrimSpace(identity.ID) == "" || strings.TrimSpace(identity.Name) == "" || ids[identity.ID] {
			return fmt.Errorf("identities require unique non-empty id and name")
		}
		ids[identity.ID] = true
	}

	evidenceIDs := make(map[string]bool, len(d.Evidence))
	for _, evidence := range d.Evidence {
		if strings.TrimSpace(evidence.ID) == "" || evidenceIDs[evidence.ID] {
			return fmt.Errorf("evidence records require unique non-empty IDs")
		}
		evidenceIDs[evidence.ID] = true
	}

	edgeKeys := make(map[string]bool, len(d.Relationships))
	for _, r := range d.Relationships {
		if !ids[r.From] || !ids[r.To] {
			return fmt.Errorf("relationship %q -> %q references unknown node", r.From, r.To)
		}
		if r.Structural && r.PathEligible {
			return fmt.Errorf("relationship %q -> %q cannot be both structural and path-eligible", r.From, r.To)
		}
		if r.From == r.To {
			return fmt.Errorf("self relationship on %q is not allowed", r.From)
		}
		if strings.TrimSpace(r.Kind) == "" {
			return fmt.Errorf("relationship %q -> %q requires a kind", r.From, r.To)
		}
		if r.Confidence < 1 || r.Confidence > 100 {
			return fmt.Errorf("relationship %q -> %q confidence must be 1..100", r.From, r.To)
		}
		if len(r.Evidence) == 0 {
			return fmt.Errorf("relationship %q -> %q requires at least one evidence reference", r.From, r.To)
		}
		for _, ref := range r.Evidence {
			if strings.TrimSpace(ref) == "" {
				return fmt.Errorf("relationship %q -> %q contains an empty evidence reference", r.From, r.To)
			}
			if len(evidenceIDs) > 0 && !evidenceIDs[ref] {
				return fmt.Errorf("relationship %q -> %q references unknown evidence %q", r.From, r.To, ref)
			}
		}
		key := r.From + "\x00" + r.To + "\x00" + r.Kind
		if edgeKeys[key] {
			return fmt.Errorf("duplicate relationship %q -> %q (%s)", r.From, r.To, r.Kind)
		}
		edgeKeys[key] = true
	}

	if len(d.EntryPoints) == 0 || len(d.Objectives) == 0 {
		return fmt.Errorf("at least one entry point and one objective are required")
	}
	if err := validateNodeList("entry_points", d.EntryPoints, ids); err != nil {
		return err
	}
	if err := validateNodeList("objectives", d.Objectives, ids); err != nil {
		return err
	}
	return nil
}

func validateNodeList(label string, values []string, ids map[string]bool) error {
	seen := make(map[string]bool, len(values))
	for _, id := range values {
		if !ids[id] {
			return fmt.Errorf("%s references unknown node %q", label, id)
		}
		if seen[id] {
			return fmt.Errorf("%s contains duplicate node %q", label, id)
		}
		seen[id] = true
	}
	return nil
}
