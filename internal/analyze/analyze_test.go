package analyze

import (
	"testing"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func TestRunFindsEvidenceBackedPath(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "test"},
		Assets: []model.Asset{
			{ID: "edge", Name: "Edge", Criticality: 2},
			{ID: "db", Name: "DB", Criticality: 5},
		},
		Relationships: []model.Relationship{
			{From: "edge", To: "db", Kind: "documented-access", PathEligible: true, Confidence: 90, Evidence: []string{"EV-1"}},
		},
		EntryPoints: []string{"edge"},
		Objectives:  []string{"db"},
	}

	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Paths) != 1 {
		t.Fatalf("want 1 path, got %d", len(got.Paths))
	}
	if got.Paths[0].Confidence != 90 {
		t.Fatalf("want 90%% confidence, got %d", got.Paths[0].Confidence)
	}
	if got.Paths[0].Score != 90 {
		t.Fatalf("want priority 90/100, got %d", got.Paths[0].Score)
	}
	if got.Paths[0].Steps[0].Evidence[0] != "EV-1" {
		t.Fatal("evidence reference was not preserved")
	}
	if got.NodeLabels["edge"] != "Edge" {
		t.Fatal("node label was not preserved")
	}
}

func TestPathConfidenceUsesFractionalProduct(t *testing.T) {
	got := pathConfidence([]Step{
		{Confidence: 50},
		{Confidence: 50},
		{Confidence: 50},
	})
	if got != 13 {
		t.Fatalf("want rounded confidence 13%%, got %d", got)
	}
}

func TestRunReportsUnreachableObjective(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "test"},
		Assets: []model.Asset{
			{ID: "a", Name: "A", Criticality: 1},
			{ID: "b", Name: "B", Criticality: 5},
		},
		EntryPoints: []string{"a"},
		Objectives:  []string{"b"},
	}
	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Unreachable) != 1 || got.Unreachable[0] != "b" {
		t.Fatalf("unexpected unreachable objectives: %#v", got.Unreachable)
	}
}

func TestRunHonorsPathLimitPerObjective(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "test"},
		Assets: []model.Asset{
			{ID: "a", Name: "A", Criticality: 1},
			{ID: "b", Name: "B", Criticality: 5},
			{ID: "c", Name: "C", Criticality: 5},
			{ID: "z", Name: "Z", Criticality: 5},
			{ID: "y", Name: "Y", Criticality: 4},
		},
		Relationships: []model.Relationship{
			{From: "a", To: "b", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"1"}},
			{From: "b", To: "z", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"2"}},
			{From: "a", To: "c", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"3"}},
			{From: "c", To: "z", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"4"}},
			{From: "a", To: "y", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"5"}},
		},
		EntryPoints: []string{"a"},
		Objectives:  []string{"z", "y"},
	}
	got, err := Run(doc, Options{MaxPaths: 1, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Paths) != 2 {
		t.Fatalf("want one path per objective, got %d", len(got.Paths))
	}
	if !got.Truncated {
		t.Fatal("expected path limit to mark analysis as truncated")
	}
}

func TestRunMarksDepthLimit(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "test"},
		Assets: []model.Asset{
			{ID: "a", Name: "A", Criticality: 1},
			{ID: "b", Name: "B", Criticality: 5},
			{ID: "c", Name: "C", Criticality: 5},
		},
		Relationships: []model.Relationship{
			{From: "a", To: "b", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"1"}},
			{From: "b", To: "c", Kind: "access", PathEligible: true, Confidence: 90, Evidence: []string{"2"}},
		},
		EntryPoints: []string{"a"},
		Objectives:  []string{"c"},
	}
	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Truncated {
		t.Fatal("expected depth limit to mark analysis as truncated")
	}
}

func TestStructuralInventoryLinksAreNotAttackPaths(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "inventory"},
		Assets: []model.Asset{
			{ID: "host", Name: "Host", Criticality: 1},
			{ID: "listener", Name: "HTTPS Listener", Criticality: 4},
		},
		Relationships: []model.Relationship{
			{From: "host", To: "listener", Kind: "hosts-listener", Confidence: 100, Evidence: []string{"EV-1"}, Structural: true},
		},
		EntryPoints: []string{"host"},
		Objectives:  []string{"listener"},
	}
	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Paths) != 0 || len(got.Unreachable) != 1 {
		t.Fatalf("structural relation incorrectly became an attack path: %+v", got)
	}
	if got.Relationships != 1 {
		t.Fatalf("structural link should remain visible in graph stats, got %d", got.Relationships)
	}
}

func TestUnclassifiedRelationshipIsNotAnAttackPath(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "observational graph"},
		Assets: []model.Asset{
			{ID: "entry", Name: "Entry", Criticality: 1},
			{ID: "target", Name: "Target", Criticality: 5},
		},
		Relationships: []model.Relationship{{From: "entry", To: "target", Kind: "observed-association", Confidence: 100, Evidence: []string{"EV-1"}}},
		EntryPoints:   []string{"entry"},
		Objectives:    []string{"target"},
	}
	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Paths) != 0 || len(got.Unreachable) != 1 {
		t.Fatalf("unclassified relationship must not be traversed: %+v", got)
	}
}

func TestRunDoesNotReportZeroStepObjectiveAsAttackPath(t *testing.T) {
	doc := model.Document{
		Engagement:  model.Engagement{Name: "local inventory"},
		Assets:      []model.Asset{{ID: "host", Name: "Host", Criticality: 1}},
		EntryPoints: []string{"host"},
		Objectives:  []string{"host"},
	}

	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Paths) != 0 {
		t.Fatalf("zero-step objective must not be an attack path: %#v", got.Paths)
	}
	if len(got.AlreadyReached) != 1 || got.AlreadyReached[0] != "host" {
		t.Fatalf("expected objective to be reported as already reached: %#v", got.AlreadyReached)
	}
	if len(got.Unreachable) != 0 {
		t.Fatalf("already-reached objective must not be reported unreachable: %#v", got.Unreachable)
	}
}
func TestRunInitializesEmptyResultSlices(t *testing.T) {
	doc := model.Document{
		Engagement: model.Engagement{Name: "empty result"},
		Assets: []model.Asset{
			{ID: "host", Name: "Host", Criticality: 1},
		},
		EntryPoints: []string{"host"},
		Objectives:  []string{"host"},
	}

	got, err := Run(doc, Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}

	if got.Paths == nil {
		t.Fatal("Paths must be an empty slice, not nil")
	}
	if got.AlreadyReached == nil {
		t.Fatal("AlreadyReached must be a non-nil slice")
	}
	if got.Unreachable == nil {
		t.Fatal("Unreachable must be an empty slice, not nil")
	}
}
