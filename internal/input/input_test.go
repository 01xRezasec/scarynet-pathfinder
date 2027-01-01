package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func TestLoadValidDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	data := `{"version":"1","engagement":{"name":"test"},"assets":[{"id":"a","name":"A","type":"host","criticality":2}],"identities":[],"relationships":[],"entry_points":["a"],"objectives":["a"]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load rejected valid input: %v", err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	data := `{"version":"1","unexpected":true,"engagement":{"name":"test"},"assets":[],"identities":[],"relationships":[],"entry_points":["x"],"objectives":["x"]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestValidateRejectsDuplicateRelationship(t *testing.T) {
	doc := validDocument()
	doc.Relationships = []model.Relationship{
		{From: "a", To: "b", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"EV-1"}},
		{From: "a", To: "b", Kind: "access", PathEligible: true, Confidence: 80, Evidence: []string{"EV-2"}},
	}
	if err := Validate(doc); err == nil || !strings.Contains(err.Error(), "duplicate relationship") {
		t.Fatalf("expected duplicate relationship error, got %v", err)
	}
}

func TestValidateRejectsDuplicateEntryPoint(t *testing.T) {
	doc := validDocument()
	doc.EntryPoints = []string{"a", "a"}
	if err := Validate(doc); err == nil || !strings.Contains(err.Error(), "duplicate node") {
		t.Fatalf("expected duplicate entry point error, got %v", err)
	}
}

func TestValidateRejectsStructuralPathEligibleRelationship(t *testing.T) {
	doc := validDocument()
	doc.Relationships[0].Structural = true
	doc.Relationships[0].PathEligible = true
	if err := Validate(doc); err == nil || !strings.Contains(err.Error(), "both structural and path-eligible") {
		t.Fatalf("expected conflicting relationship classification error, got %v", err)
	}
}

func TestValidateRejectsEmptyEvidenceReference(t *testing.T) {
	doc := validDocument()
	doc.Relationships = []model.Relationship{
		{From: "a", To: "b", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{" "}},
	}
	if err := Validate(doc); err == nil || !strings.Contains(err.Error(), "empty evidence") {
		t.Fatalf("expected empty evidence error, got %v", err)
	}
}

func validDocument() model.Document {
	return model.Document{
		Engagement: model.Engagement{Name: "test"},
		Assets: []model.Asset{
			{ID: "a", Name: "A", Criticality: 1},
			{ID: "b", Name: "B", Criticality: 5},
		},
		Relationships: []model.Relationship{
			{From: "a", To: "b", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"EV-1"}},
		},
		EntryPoints: []string{"a"},
		Objectives:  []string{"b"},
	}
}
