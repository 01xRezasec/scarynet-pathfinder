package passive

import (
	"testing"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func TestImportDomainObservationsAddsEvidenceAndStructuralEdgesOnly(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	doc := model.Document{
		Version:       "1",
		Collection:    model.Collection{Collector: "public-ct+dns"},
		Assets:        []model.Asset{{ID: "hostname/example.com", Name: "example.com", Type: "hostname", Criticality: 1}},
		Evidence:      []model.Evidence{},
		Relationships: []model.Relationship{},
	}
	observations := []DomainObservation{{
		SchemaVersion: "1", Collector: "approved-domain-dns-tls-http", Domain: "example.com", ObservedAt: now,
		DNS:         DNSObservation{Addresses: []string{"192.0.2.10"}},
		TLS:         &TLSObservation{Subject: "CN=example.com", Issuer: "Test CA", SHA256: "abc123", Verified: true, Verification: "verified"},
		HTTP:        &HTTPObservation{StatusCode: 200, Protocol: "HTTP/2.0", Headers: map[string]string{"Server": "test"}},
		Limitations: []string{"No exploitability assessed."},
	}}
	if err := ImportDomainObservations(&doc, observations); err != nil {
		t.Fatal(err)
	}
	if len(doc.Assets) != 2 {
		t.Fatalf("assets = %d, want 2", len(doc.Assets))
	}
	if len(doc.Evidence) != 3 {
		t.Fatalf("evidence = %d, want 3", len(doc.Evidence))
	}
	if len(doc.Relationships) != 1 {
		t.Fatalf("relationships = %d, want 1", len(doc.Relationships))
	}
	edge := doc.Relationships[0]
	if edge.Kind != "resolves-to" || !edge.Structural || edge.PathEligible {
		t.Fatalf("unsafe edge flags: %+v", edge)
	}
	for _, ev := range doc.Evidence {
		if ev.Subject != "example.com" {
			t.Fatalf("unexpected evidence subject: %+v", ev)
		}
	}
}

func TestImportDomainObservationsRejectsUnimportedDomain(t *testing.T) {
	doc := model.Document{Assets: []model.Asset{{ID: "hostname/allowed.example", Name: "allowed.example", Type: "hostname"}}}
	err := ImportDomainObservations(&doc, []DomainObservation{{
		SchemaVersion: "1", Collector: "approved-domain-dns-tls-http", Domain: "outside.example", ObservedAt: time.Now().UTC(),
	}})
	if err == nil {
		t.Fatal("expected out-of-graph domain rejection")
	}
	if len(doc.Assets) != 1 || len(doc.Evidence) != 0 {
		t.Fatal("graph mutated after rejected observation")
	}
}

func TestImportDomainObservationsRejectsInvalidAddressWithoutMutation(t *testing.T) {
	doc := model.Document{Assets: []model.Asset{{ID: "hostname/example.com", Name: "example.com", Type: "hostname"}}}
	err := ImportDomainObservations(&doc, []DomainObservation{{
		SchemaVersion: "1", Collector: "approved-domain-dns-tls-http", Domain: "example.com", ObservedAt: time.Now().UTC(),
		DNS: DNSObservation{Addresses: []string{"not-an-ip"}},
	}})
	if err == nil {
		t.Fatal("expected invalid address rejection")
	}
	if len(doc.Assets) != 1 || len(doc.Evidence) != 0 {
		t.Fatal("graph mutated after rejected observation")
	}
}
