package relationships

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

type Bundle struct {
	SchemaVersion string      `json:"schema_version"`
	Assertions    []Assertion `json:"assertions"`
}

type Assertion struct {
	From           string    `json:"from"`
	To             string    `json:"to"`
	Kind           string    `json:"kind"`
	Classification string    `json:"classification"`
	Confidence     int       `json:"confidence"`
	Status         string    `json:"status"`
	Method         string    `json:"validation_method"`
	Reviewer       string    `json:"reviewer"`
	Source         string    `json:"source"`
	ObservedAt     time.Time `json:"observed_at"`
	EvidenceKind   string    `json:"evidence_kind"`
	Artifact       string    `json:"artifact"`
	SHA256         string    `json:"sha256"`
	Notes          string    `json:"notes,omitempty"`
}

var accessEvidence = map[string]string{
	"authenticated-session":     "identity-provider-audit",
	"application-role":          "application-authorization-export",
	"service-execution-context": "service-identity-audit",
	"database-connectivity":     "database-grant-export",
	"cloud-role-assumption":     "cloud-iam-policy-export",
	"directory-admin-right":     "directory-acl-export",
	"remote-admin-access":       "remote-access-policy-export",
	"network-policy-permits":    "network-policy-export",
	"delegated-administration":  "delegation-audit",
}

var correlationKinds = map[string]bool{
	"shared-address": true, "within-network-prefix": true, "service-reference": true,
	"same-principal": true, "shared-hosting": true, "cloud-resource-reference": true,
}

func Load(path string) (Bundle, error) {
	var bundle Bundle
	info, err := os.Stat(path)
	if err != nil {
		return bundle, fmt.Errorf("stat assertion bundle: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return bundle, fmt.Errorf("assertion bundle must be a regular file no larger than 1 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return bundle, fmt.Errorf("read assertion bundle: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return bundle, fmt.Errorf("parse assertion bundle: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return bundle, fmt.Errorf("assertion bundle must contain exactly one JSON document")
	}
	if bundle.SchemaVersion != "1" || len(bundle.Assertions) == 0 {
		return bundle, fmt.Errorf("unsupported or empty assertion bundle")
	}
	return bundle, nil
}

// Apply verifies artifact digests and imports reviewed assertions. Artifact bytes are never copied into the graph.
func Apply(doc *model.Document, bundle Bundle, evidenceRoot string) error {
	if doc == nil || bundle.SchemaVersion != "1" || len(bundle.Assertions) == 0 {
		return fmt.Errorf("document and a non-empty version 1 assertion bundle are required")
	}
	original := doc
	working := *doc
	working.Assets = append([]model.Asset(nil), doc.Assets...)
	working.Identities = append([]model.Identity(nil), doc.Identities...)
	working.Evidence = append([]model.Evidence(nil), doc.Evidence...)
	working.Relationships = append([]model.Relationship(nil), doc.Relationships...)
	working.EntryPoints = append([]string(nil), doc.EntryPoints...)
	working.Objectives = append([]string(nil), doc.Objectives...)
	working.Collection.Limitations = append([]string(nil), doc.Collection.Limitations...)
	doc = &working
	nodes := map[string]bool{}
	for _, a := range doc.Assets {
		nodes[a.ID] = true
	}
	for _, i := range doc.Identities {
		nodes[i.ID] = true
	}
	root, err := filepath.EvalSymlinks(evidenceRoot)
	if err != nil {
		return fmt.Errorf("resolve evidence root: %w", err)
	}
	for n, a := range bundle.Assertions {
		if !nodes[a.From] || !nodes[a.To] || a.From == a.To {
			return fmt.Errorf("assertion %d references an unknown or identical endpoint", n)
		}
		if a.Confidence < 1 || a.Confidence > 100 {
			return fmt.Errorf("assertion %d confidence must be 1..100", n)
		}
		if strings.TrimSpace(a.Kind) == "" || strings.TrimSpace(a.Source) == "" || strings.TrimSpace(a.Method) == "" || a.ObservedAt.IsZero() {
			return fmt.Errorf("assertion %d requires kind, source, validation_method and observed_at", n)
		}
		pathEligible := false
		switch a.Classification {
		case "access":
			evidenceKind, ok := accessEvidence[a.Kind]
			if !ok || (a.EvidenceKind != evidenceKind && a.EvidenceKind != "access-validation") {
				return fmt.Errorf("assertion %d uses an unsupported access kind/evidence-kind combination", n)
			}
			if a.Status != "confirmed" || strings.TrimSpace(a.Reviewer) == "" {
				return fmt.Errorf("access assertion %d must be confirmed and identify a reviewer", n)
			}
			pathEligible = true
		case "correlation":
			if !correlationKinds[a.Kind] || (a.Status != "observed" && a.Status != "reviewed") || a.EvidenceKind != "correlation-observation" {
				return fmt.Errorf("assertion %d is not a valid correlation-only assertion", n)
			}
		default:
			return fmt.Errorf("assertion %d classification must be access or correlation", n)
		}
		hash, err := verifyArtifact(root, a.Artifact, a.SHA256)
		if err != nil {
			return fmt.Errorf("assertion %d artifact: %w", n, err)
		}
		for _, edge := range doc.Relationships {
			if edge.From == a.From && edge.To == a.To && edge.Kind == a.Kind {
				return fmt.Errorf("assertion %d duplicates an existing relationship", n)
			}
		}
		evidenceID := "ev/assertion/" + digest(a.From+"|"+a.To+"|"+a.Kind+"|"+a.Source+"|"+a.ObservedAt.UTC().Format(time.RFC3339Nano)+"|"+hash)
		for _, evidence := range doc.Evidence {
			if evidence.ID == evidenceID {
				return fmt.Errorf("assertion %d duplicates existing evidence", n)
			}
		}
		attrs := map[string]string{"artifact": filepath.ToSlash(a.Artifact), "artifact_sha256": hash, "validation_status": a.Status, "validation_method": a.Method, "classification": a.Classification}
		if a.Reviewer != "" {
			attrs["reviewer"] = a.Reviewer
		}
		doc.Evidence = append(doc.Evidence, model.Evidence{ID: evidenceID, Kind: a.EvidenceKind, Source: a.Source, ObservedAt: a.ObservedAt.UTC(), Collector: "operator-verified-evidence-import", Subject: a.From + " -> " + a.To, Attributes: attrs})
		doc.Relationships = append(doc.Relationships, model.Relationship{From: a.From, To: a.To, Kind: a.Kind, Confidence: a.Confidence, Evidence: []string{evidenceID}, Notes: a.Notes, Structural: a.Classification == "correlation", PathEligible: pathEligible})
	}
	if !strings.Contains(doc.Collection.Collector, "evidence-assertions") {
		if doc.Collection.Collector == "" {
			doc.Collection.Collector = "evidence-assertions"
		} else {
			doc.Collection.Collector += "+evidence-assertions"
		}
	}
	doc.Collection.Limitations = append(doc.Collection.Limitations, "Imported access transitions are analyst attestations backed by hash-verified artifacts; PathFinder verifies file integrity and metadata, not the truth or sufficiency of artifact contents.", "Reviewers must independently validate authorization, evidence relevance, freshness, and operational applicability.")
	*original = working
	return nil
}

func verifyArtifact(root, relative, expected string) (string, error) {
	if strings.TrimSpace(relative) == "" || filepath.IsAbs(relative) || filepath.Clean(relative) != relative {
		return "", fmt.Errorf("artifact must be a clean relative path inside --evidence-dir")
	}
	if len(expected) != 64 {
		return "", fmt.Errorf("sha256 must contain 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return "", fmt.Errorf("invalid sha256")
	}
	candidate := filepath.Join(root, relative)
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("artifact path escapes evidence directory")
	}
	full := root
	parts := strings.Split(relative, string(os.PathSeparator))
	for index, part := range parts {
		full = filepath.Join(full, part)
		info, err := os.Lstat(full)
		if err != nil {
			return "", fmt.Errorf("cannot access artifact: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("artifact path must not contain symlinks")
		}
		if index < len(parts)-1 && !info.IsDir() {
			return "", fmt.Errorf("artifact path component is not a directory")
		}
		if index == len(parts)-1 && (!info.Mode().IsRegular() || info.Size() > 10<<20) {
			return "", fmt.Errorf("artifact must be a regular file no larger than 10 MiB")
		}
	}
	file, err := os.Open(full)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("hash artifact: %w", err)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return "", fmt.Errorf("sha256 mismatch (actual %s)", actual)
	}
	return actual, nil
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
