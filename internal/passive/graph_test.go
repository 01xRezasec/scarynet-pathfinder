package passive

import (
	"testing"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
)

func TestBuildGraphKeepsDNSLinksStructural(t *testing.T) {
	observed := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	result := Result{SchemaVersion: "1", Collector: "public-ct+dns", CompletedAt: observed, ApprovedDomains: []string{"example.com"}, Assets: []Asset{
		{Hostname: "example.com", Source: "CT", ObservedAt: observed, Confidence: 85, Disposition: "observed-in-approved-domain"},
		{Hostname: "api.example.com", Addresses: []string{"192.0.2.10"}, Source: "CT", ObservedAt: observed, Confidence: 95, Disposition: "observed-in-approved-domain"},
	}}
	doc, err := BuildGraph(result, "test", "hostname/example.com", "ip/v4-c000020a")
	if err != nil {
		t.Fatal(err)
	}
	if err := input.Validate(doc); err != nil {
		t.Fatalf("graph must validate: %v", err)
	}
	if len(doc.Assets) != 3 || len(doc.Evidence) != 4 || len(doc.Relationships) != 1 {
		t.Fatalf("unexpected graph shape: assets=%d evidence=%d edges=%d", len(doc.Assets), len(doc.Evidence), len(doc.Relationships))
	}
	for _, edge := range doc.Relationships {
		if !edge.Structural || edge.PathEligible {
			t.Fatalf("DNS edge must not be path eligible: %+v", edge)
		}
	}
}

func TestBuildGraphRejectsUnknownSelectionsAndInvalidAddresses(t *testing.T) {
	result := Result{SchemaVersion: "1", Collector: "test", ApprovedDomains: []string{"example.com"}, Assets: []Asset{{Hostname: "example.com", Confidence: 90}}}
	if _, err := BuildGraph(result, "test", "hostname/missing.example", "hostname/example.com"); err == nil {
		t.Fatal("expected unknown entry point to fail")
	}
	result.Assets[0].Addresses = []string{"not-an-ip"}
	if _, err := BuildGraph(result, "test", "hostname/example.com", "hostname/example.com"); err == nil {
		t.Fatal("expected invalid address to fail")
	}
}

func TestBuildGraphKeepsDNSEvidenceSpecificToEachHostname(t *testing.T) {
	observed := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	result := Result{SchemaVersion: "1", Collector: "public-ct+dns", CompletedAt: observed, ApprovedDomains: []string{"example.com"}, Assets: []Asset{
		{Hostname: "one.example.com", Addresses: []string{"192.0.2.10"}, Source: "CT", ObservedAt: observed, Confidence: 95},
		{Hostname: "two.example.com", Addresses: []string{"192.0.2.10"}, Source: "CT", ObservedAt: observed, Confidence: 95},
	}}
	doc, err := BuildGraph(result, "test", "hostname/one.example.com", "ip/v4-c000020a")
	if err != nil {
		t.Fatal(err)
	}
	dnsEdges := 0
	seenSubjects := map[string]bool{}
	for _, edge := range doc.Relationships {
		if edge.Kind != "resolves-to" {
			continue
		}
		dnsEdges++
		if len(edge.Evidence) != 1 {
			t.Fatalf("expected one edge-specific evidence reference: %+v", edge)
		}
		for _, evidence := range doc.Evidence {
			if evidence.ID == edge.Evidence[0] {
				seenSubjects[evidence.Subject] = true
			}
		}
	}
	if dnsEdges != 2 {
		t.Fatalf("expected two hostname-to-IP relationships, got %d", dnsEdges)
	}
	if !seenSubjects["one.example.com"] || !seenSubjects["two.example.com"] {
		t.Fatalf("DNS relationship evidence must identify each hostname, got %#v", seenSubjects)
	}
}

func TestBuildGraphRejectsHostnameOutsideApprovedDomains(t *testing.T) {
	result := Result{
		SchemaVersion:   "1",
		Collector:       "public-ct+dns",
		ApprovedDomains: []string{"example.com"},
		Assets:          []Asset{{Hostname: "not-example.net", Confidence: 90}},
	}
	if _, err := BuildGraph(result, "test", "hostname/not-example.net", "hostname/not-example.net"); err == nil {
		t.Fatal("expected out-of-scope hostname to be rejected")
	}
}
