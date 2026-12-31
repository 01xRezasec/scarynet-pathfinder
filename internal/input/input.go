package input

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func Load(path string) (model.Document, error) {
	var d model.Document
	b, err := os.ReadFile(path)
	if err != nil { return d, fmt.Errorf("read input: %w", err) }
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil { return d, fmt.Errorf("parse input JSON: %w", err) }
	if d.Version != "1" { return d, fmt.Errorf("unsupported input version %q (expected 1)", d.Version) }
	if err := Validate(d); err != nil { return d, err }
	return d, nil
}

func Validate(d model.Document) error {
	if d.Engagement.Name == "" { return fmt.Errorf("engagement.name is required") }
	ids := map[string]bool{}
	for _, a := range d.Assets {
		if a.ID == "" || a.Name == "" || ids[a.ID] { return fmt.Errorf("assets require unique non-empty id and name") }
		if a.Criticality < 1 || a.Criticality > 5 { return fmt.Errorf("asset %q criticality must be 1..5", a.ID) }
		ids[a.ID] = true
	}
	for _, i := range d.Identities {
		if i.ID == "" || i.Name == "" || ids[i.ID] { return fmt.Errorf("identities require unique non-empty id and name") }
		ids[i.ID] = true
	}
	for _, r := range d.Relationships {
		if !ids[r.From] || !ids[r.To] { return fmt.Errorf("relationship %q -> %q references unknown node", r.From, r.To) }
		if r.From == r.To { return fmt.Errorf("self relationship on %q is not allowed", r.From) }
		if r.Confidence < 1 || r.Confidence > 100 { return fmt.Errorf("relationship confidence must be 1..100") }
		if r.Kind == "" || len(r.Evidence) == 0 { return fmt.Errorf("relationship %q -> %q requires kind and at least one evidence reference", r.From, r.To) }
	}
	for _, id := range append(append([]string{}, d.EntryPoints...), d.Objectives...) {
		if !ids[id] { return fmt.Errorf("entry point/objective references unknown node %q", id) }
	}
	if len(d.EntryPoints)==0 || len(d.Objectives)==0 { return fmt.Errorf("at least one entry point and one objective are required") }
	return nil
}

// byteReader avoids accepting trailing JSON values.
type reader struct { b []byte; i int }
func bytesReader(b []byte) *reader { return &reader{b:b} }
func (r *reader) Read(p []byte) (int,error) {
	if r.i >= len(r.b) { return 0, os.ErrClosed }
	n:=copy(p,r.b[r.i:]); r.i+=n; return n,nil
}
