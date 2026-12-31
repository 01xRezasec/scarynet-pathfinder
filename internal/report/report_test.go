package report

import (
	"strings"
	"testing"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func TestHTMLIncludesInventoryEvidenceAndRelationships(t *testing.T) {
	doc := model.Document{
		Version:       "1",
		Collection:    model.Collection{Collector: "test-collector", CollectedAt: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Limitations: []string{"local-only"}},
		Engagement:    model.Engagement{Name: "Test engagement", Scope: "example.test"},
		Assets:        []model.Asset{{ID: "host/test", Name: "test-host", Type: "host", Criticality: 3, Provenance: model.Provenance{Source: "test-collector", Collector: "test-collector", Method: "read-only"}}},
		Evidence:      []model.Evidence{{ID: "ev/host-test", Kind: "host-metadata", Source: "test-collector", Subject: "host/test", Attributes: map[string]string{"platform": "Debian"}}},
		Relationships: []model.Relationship{{From: "host/test", To: "host/test", Kind: "observed", Confidence: 100, Evidence: []string{"ev/host-test"}, Structural: true}},
		EntryPoints:   []string{"host/test"},
		Objectives:    []string{"host/test"},
	}
	result := analyze.Result{Engagement: "Test engagement", NodeLabels: map[string]string{"host/test": "test-host"}, Nodes: 1, Relationships: 1}
	html, err := HTML(doc, result)
	if err != nil {
		t.Fatal(err)
	}
	out := string(html)
	for _, want := range []string{"Asset inventory", "Evidence register", "Relationship map", "test-host", "test-collector", "local-only", "Structural"} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
}

func TestTextReportsAlreadyReachedObjectiveWithoutCallingItAttackPath(t *testing.T) {
	result := analyze.Result{
		Engagement:     "Local inventory",
		NodeLabels:     map[string]string{"host/test": "test-host"},
		AlreadyReached: []string{"host/test"},
	}
	out := Text(result)
	if strings.Contains(out, "Candidate paths: 1") {
		t.Fatal("already-reached objective must not be counted as a candidate path")
	}
	if !strings.Contains(out, "Objectives already at an entry point") {
		t.Fatal("text report must explain the already-reached objective")
	}
}
