package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEndEvidenceImportAndReports(t *testing.T) {
	root := t.TempDir()
	evidenceDir := filepath.Join(root, "evidence")
	if err := os.Mkdir(evidenceDir, 0700); err != nil {
		t.Fatal(err)
	}

	accessArtifact := []byte(`{"event":"authorized-test-account-session","subject":"operator","target":"database"}`)
	correlationArtifact := []byte(`{"observation":"two assets share a documented address"}`)
	if err := os.WriteFile(filepath.Join(evidenceDir, "access.json"), accessArtifact, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evidenceDir, "correlation.json"), correlationArtifact, 0600); err != nil {
		t.Fatal(err)
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}

	graph := map[string]any{
		"version":    "1",
		"engagement": map[string]any{"name": "CLI end-to-end validation", "scope": "Synthetic fixture only"},
		"assets": []any{
			map[string]any{"id": "entry", "name": "Remote Access Gateway", "type": "network-edge", "criticality": 3},
			map[string]any{"id": "database", "name": "Customer Database", "type": "database", "criticality": 5},
		},
		"identities":    []any{},
		"evidence":      []any{},
		"relationships": []any{},
		"entry_points":  []string{"entry"},
		"objectives":    []string{"database"},
	}
	graphBytes, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	graphPath := filepath.Join(root, "engagement.json")
	if err := os.WriteFile(graphPath, graphBytes, 0600); err != nil {
		t.Fatal(err)
	}

	assertions := map[string]any{
		"schema_version": "1",
		"assertions": []any{
			map[string]any{
				"from": "entry", "to": "database", "kind": "authenticated-session",
				"classification": "access", "confidence": 95, "status": "confirmed",
				"validation_method": "Controlled synthetic test fixture",
				"reviewer":          "integration-test", "source": "Synthetic identity-provider audit",
				"observed_at":   "2027-01-01T00:00:00Z",
				"evidence_kind": "identity-provider-audit", "artifact": "access.json",
				"sha256": digest(accessArtifact), "notes": "Synthetic end-to-end fixture.",
			},
			map[string]any{
				"from": "entry", "to": "database", "kind": "shared-address",
				"classification": "correlation", "confidence": 100, "status": "observed",
				"validation_method": "Synthetic shared-address observation review",
				"reviewer":          "integration-test", "source": "Synthetic correlation observation",
				"observed_at":   "2027-01-01T00:00:00Z",
				"evidence_kind": "correlation-observation", "artifact": "correlation.json",
				"sha256": digest(correlationArtifact), "notes": "Must remain non-traversable.",
			},
		},
	}
	assertionBytes, err := json.Marshal(assertions)
	if err != nil {
		t.Fatal(err)
	}
	assertionPath := filepath.Join(root, "assertions.json")
	if err := os.WriteFile(assertionPath, assertionBytes, 0600); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) {
		t.Helper()
		cmd := exec.Command("go", append([]string{"run", "."}, args...)...)
		output, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("pathfinder %s failed: %v\n%s", strings.Join(args, " "), runErr, output)
		}
	}

	enrichedPath := filepath.Join(root, "enriched.json")
	runCLI("import-relationships", "--input", graphPath, "--assertions", assertionPath,
		"--evidence-dir", evidenceDir, "--output", enrichedPath)

	enrichedBytes, err := os.ReadFile(enrichedPath)
	if err != nil {
		t.Fatal(err)
	}
	var enriched map[string]any
	if err := json.Unmarshal(enrichedBytes, &enriched); err != nil {
		t.Fatal(err)
	}
	relationships, ok := enriched["relationships"].([]any)
	if !ok || len(relationships) != 2 {
		t.Fatalf("expected imported access and correlation relationships, got %#v", enriched["relationships"])
	}

	jsonPath := filepath.Join(root, "report.json")
	runCLI("analyze", "--input", enrichedPath, "--format", "json", "--output", jsonPath)
	reportBytes, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatal(err)
	}
	paths, ok := report["Paths"].([]any)
	if !ok || len(paths) != 1 {
		t.Fatalf("expected exactly one candidate path, got %#v", report["paths"])
	}
	path := paths[0].(map[string]any)
	steps := path["Steps"].([]any)
	if len(steps) != 1 || steps[0].(map[string]any)["Kind"] != "authenticated-session" {
		t.Fatalf("correlation-only edge was incorrectly traversed: %#v", steps)
	}

	htmlPath := filepath.Join(root, "report.html")
	runCLI("analyze", "--input", enrichedPath, "--format", "html", "--output", htmlPath)
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, expected := range []string{
		"CLI end-to-end validation", "Remote Access Gateway", "Customer Database",
		"Evidence register", "Relationship map", "authenticated-session",
		"Candidate path 1", "correlation-observation",
	} {
		if !strings.Contains(html, expected) {
			t.Errorf("HTML report missing %q", expected)
		}
	}
}


func TestPublishedDemoFixtureProducesFourStepCandidate(t *testing.T) {
	outDir := t.TempDir()
	enriched := filepath.Join(outDir, "enriched.json")
	reportPath := filepath.Join(outDir, "report.json")
	htmlPath := filepath.Join(outDir, "report.html")

	run := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command("go", append([]string{"run", "."}, args...)...)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pathfinder %s failed: %v\\n%s", strings.Join(args, " "), err, output)
		}
		return output
	}

	run("import-relationships",
		"--input", "../../examples/demo/engagement.json",
		"--assertions", "../../examples/demo/assertions.json",
		"--evidence-dir", "../../examples/demo/evidence",
		"--output", enriched)
	run("analyze", "--input", enriched, "--format", "json", "--output", reportPath)
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	paths, ok := report["Paths"].([]any)
	if !ok || len(paths) != 1 {
		t.Fatalf("expected one candidate path from published demo, got %#v", report["Paths"])
	}
	steps, ok := paths[0].(map[string]any)["Steps"].([]any)
	if !ok || len(steps) != 4 {
		t.Fatalf("expected four evidence-backed transitions, got %#v", paths[0])
	}
	run("analyze", "--input", enriched, "--format", "html", "--output", htmlPath)
	html, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"ScaryNet PathFinder", "Remote Access Gateway", "Support Operator",
		"Internal Application", "Application Service Identity", "Customer Database",
		"Evidence register", "Candidate path 1", "65%",
	} {
		if !strings.Contains(string(html), expected) {
			t.Errorf("published demo HTML report missing %q", expected)
		}
	}
}
