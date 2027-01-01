package passive

import (
	"testing"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
)

func TestBuildCombinedGraphCorrelatesObservedIPInsideApprovedCIDR(t *testing.T) {
	observed := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC)
	domain := Result{
		SchemaVersion: "1", Collector: "public-ct+dns", CompletedAt: observed,
		ApprovedDomains: []string{"example.com"},
		Assets:          []Asset{{Hostname: "api.example.com", Addresses: []string{"192.0.2.10"}, Source: "CT", ObservedAt: observed, Confidence: 95}},
	}
	network := NetworkResult{
		SchemaVersion: "1", Collector: "public-rdap", CompletedAt: observed,
		ApprovedSeeds: []string{"cidr:192.0.2.0/24"},
	}
	doc, err := BuildCombinedGraph(domain, network, "CIDR correlation", "hostname/api.example.com", "network/cidr/"+stableID("192.0.2.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, edge := range doc.Relationships {
		if edge.Kind == "within-network-prefix" {
			found = edge.Structural && !edge.PathEligible && len(edge.Evidence) == 2
		}
	}
	if !found {
		t.Fatal("expected an evidence-backed structural CIDR containment correlation")
	}
	if err := input.Validate(doc); err != nil {
		t.Fatalf("combined graph must validate: %v", err)
	}
}
