package relationships

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func fixture() model.Document {
	return model.Document{
		Version: "1", Engagement: model.Engagement{Name: "test"},
		Assets:        []model.Asset{{ID: "edge", Name: "edge", Criticality: 2}},
		Identities:    []model.Identity{{ID: "identity", Name: "identity", Kind: "human"}},
		Relationships: []model.Relationship{}, Evidence: []model.Evidence{},
		EntryPoints: []string{"edge"}, Objectives: []string{"identity"},
	}
}

func assertionBundle(content []byte, classification, status, kind, evidenceKind string) Bundle {
	sum := sha256.Sum256(content)
	return Bundle{
		SchemaVersion: "1",
		Assertions: []Assertion{{
			From: "edge", To: "identity", Kind: kind, Classification: classification,
			Confidence: 95, Status: status, Method: "controlled test and audit correlation",
			Reviewer: "assessor-1", Source: "sanitized audit export",
			ObservedAt:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			EvidenceKind: evidenceKind, Artifact: "audit.txt", SHA256: hex.EncodeToString(sum[:]),
		}},
	}
}

func TestApplyImportsHashVerifiedAccessTransition(t *testing.T) {
	root := t.TempDir()
	content := []byte("sanitized identity-provider audit")
	if err := os.WriteFile(filepath.Join(root, "audit.txt"), content, 0600); err != nil {
		t.Fatal(err)
	}
	doc := fixture()
	bundle := assertionBundle(content, "access", "confirmed", "authenticated-session", "identity-provider-audit")
	if err := Apply(&doc, bundle, root); err != nil {
		t.Fatal(err)
	}
	if len(doc.Relationships) != 1 || !doc.Relationships[0].PathEligible || doc.Relationships[0].Structural {
		t.Fatalf("unexpected edge: %+v", doc.Relationships)
	}
	if err := input.Validate(doc); err != nil {
		t.Fatalf("invalid imported graph: %v", err)
	}
	result, err := analyze.Run(doc, analyze.Options{MaxPaths: 10, MaxDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Paths) != 1 || len(result.Paths[0].Steps) != 1 || result.Paths[0].Steps[0].Kind != "authenticated-session" {
		t.Fatalf("expected a single evidence-backed candidate path, got %+v", result.Paths)
	}
}

func TestApplyRejectsTamperedArtifact(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "audit.txt"), []byte("changed"), 0600)
	doc := fixture()
	bundle := assertionBundle([]byte("expected"), "access", "confirmed", "authenticated-session", "identity-provider-audit")
	if err := Apply(&doc, bundle, root); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
}

func TestApplyKeepsCorrelationNonTraversable(t *testing.T) {
	root := t.TempDir()
	content := []byte("shared address observation")
	_ = os.WriteFile(filepath.Join(root, "audit.txt"), content, 0600)
	doc := fixture()
	bundle := assertionBundle(content, "correlation", "observed", "shared-address", "correlation-observation")
	if err := Apply(&doc, bundle, root); err != nil {
		t.Fatal(err)
	}
	edge := doc.Relationships[0]
	if !edge.Structural || edge.PathEligible {
		t.Fatalf("correlation became traversable: %+v", edge)
	}
}

func TestApplyRejectsUnconfirmedAccess(t *testing.T) {
	root := t.TempDir()
	content := []byte("audit")
	_ = os.WriteFile(filepath.Join(root, "audit.txt"), content, 0600)
	doc := fixture()
	bundle := assertionBundle(content, "access", "observed", "authenticated-session", "identity-provider-audit")
	if err := Apply(&doc, bundle, root); err == nil {
		t.Fatal("expected unconfirmed access assertion to fail")
	}
}

func TestVerifyArtifactRejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	_, err := verifyArtifact(root, "../outside.txt", strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "escapes evidence directory") {
		t.Fatalf("expected path traversal to be rejected, got %v", err)
	}
}

func TestApplyDoesNotPartiallyMutateOnFailure(t *testing.T) {
	root := t.TempDir()
	content := []byte("valid first artifact")
	if err := os.WriteFile(filepath.Join(root, "audit.txt"), content, 0600); err != nil {
		t.Fatal(err)
	}
	doc := fixture()
	beforeEvidence := len(doc.Evidence)
	beforeRelationships := len(doc.Relationships)
	first := assertionBundle(content, "access", "confirmed", "authenticated-session", "identity-provider-audit").Assertions[0]
	second := first
	second.To = "missing-node"
	bundle := Bundle{SchemaVersion: "1", Assertions: []Assertion{first, second}}
	if err := Apply(&doc, bundle, root); err == nil {
		t.Fatal("expected invalid second assertion to fail")
	}
	if len(doc.Evidence) != beforeEvidence || len(doc.Relationships) != beforeRelationships {
		t.Fatalf("failed import partially mutated the graph: evidence=%d relationships=%d", len(doc.Evidence), len(doc.Relationships))
	}
}
