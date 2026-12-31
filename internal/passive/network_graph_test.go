package passive

import (
	"testing"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
)

func TestBuildCombinedGraphKeepsASNPrefixesExternalAndStructural(t *testing.T) {
	observed := time.Date(2027, 1, 1, 1, 2, 3, 0, time.UTC)
	domain := Result{
		SchemaVersion: "1", Collector: "public-ct+dns", CompletedAt: observed,
		ApprovedDomains: []string{"example.com"},
		Assets:          []Asset{{Hostname: "example.com", Source: "CT", ObservedAt: observed, Confidence: 90}},
	}
	network := NetworkResult{
		SchemaVersion: "1", Collector: "public-rdap+ripe-stat", CompletedAt: observed,
		ApprovedSeeds: []string{"asn:AS64500"},
		Assets: []NetworkAsset{
			{Value: "AS64500", Kind: "asn", Source: "operator-approved-scope", ObservedAt: observed, Confidence: 100, Disposition: "observed-in-approved-scope"},
			{Value: "198.51.100.0/24", Kind: "announced-prefix", Source: "RIPEstat announced-prefixes", ObservedAt: observed, Confidence: 70, Disposition: "correlated-third-party-review-required", Attributes: map[string]string{"origin_asn": "AS64500", "ownership": "unverified"}},
		},
	}
	prefixID := "network/prefix/" + stableID("198.51.100.0/24")
	doc, err := BuildCombinedGraph(domain, network, "combined test", "hostname/example.com", prefixID)
	if err != nil {
		t.Fatal(err)
	}
	if err := input.Validate(doc); err != nil {
		t.Fatalf("combined graph must validate: %v", err)
	}
	var prefixFound, edgeFound bool
	for _, asset := range doc.Assets {
		if asset.ID == prefixID {
			prefixFound = asset.External && asset.Type == "announced-network-prefix"
		}
	}
	for _, edge := range doc.Relationships {
		if edge.Kind == "announces-prefix" {
			edgeFound = edge.Structural && !edge.PathEligible && edge.From == "network/asn/as64500" && edge.To == prefixID
		}
	}
	if !prefixFound || !edgeFound {
		t.Fatalf("ASN prefix must be external and structural: prefix=%v edge=%v", prefixFound, edgeFound)
	}
}

func TestBuildCombinedGraphRejectsPrefixFromUnapprovedASN(t *testing.T) {
	domain := Result{
		SchemaVersion: "1", Collector: "public-ct+dns",
		ApprovedDomains: []string{"example.com"},
		Assets:          []Asset{{Hostname: "example.com", Source: "CT", Confidence: 90}},
	}
	network := NetworkResult{
		SchemaVersion: "1", Collector: "public-rdap+ripe-stat",
		ApprovedSeeds: []string{"asn:AS64500"},
		Assets: []NetworkAsset{{
			Value: "203.0.113.0/24", Kind: "announced-prefix", Source: "RIPEstat",
			Confidence: 70, Attributes: map[string]string{"origin_asn": "AS64501"},
		}},
	}
	if _, err := BuildCombinedGraph(domain, network, "test", "hostname/example.com", "hostname/example.com"); err == nil {
		t.Fatal("expected prefix associated with an unapproved ASN to be rejected")
	}
}
