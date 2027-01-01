package passive

import (
	"testing"

	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func TestAppendSharedAddressCorrelationsAreStructural(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "shared-address test"},
		Assets: []model.Asset{
			{ID: "hostname/a.example", Name: "a.example", Criticality: 1},
			{ID: "hostname/b.example", Name: "b.example", Criticality: 1},
			{ID: "ip/v4-c0000201", Name: "192.0.2.1", Criticality: 1},
		},
		Evidence: []model.Evidence{
			{ID: "ev-a", Kind: "dns", Source: "dns", Subject: "a"},
			{ID: "ev-b", Kind: "dns", Source: "dns", Subject: "b"},
		},
		Relationships: []model.Relationship{
			{From: "hostname/a.example", To: "ip/v4-c0000201", Kind: "resolves-to", Confidence: 90, Evidence: []string{"ev-a"}, Structural: true},
			{From: "hostname/b.example", To: "ip/v4-c0000201", Kind: "resolves-to", Confidence: 80, Evidence: []string{"ev-b"}, Structural: true},
		},
		Identities:  []model.Identity{},
		EntryPoints: []string{"hostname/a.example"},
		Objectives:  []string{"hostname/b.example"},
	}
	appendSharedAddressCorrelations(&doc)
	if len(doc.Relationships) != 3 {
		t.Fatalf("expected 1 correlation edge, got %d", len(doc.Relationships))
	}
	edge := doc.Relationships[2]
	if edge.Kind != "shares-address" || !edge.Structural || edge.PathEligible || edge.Confidence != 80 || len(edge.Evidence) != 2 {
		t.Fatalf("unexpected edge: %+v", edge)
	}
	if err := input.Validate(doc); err != nil {
		t.Fatalf("correlation graph invalid: %v", err)
	}
}
