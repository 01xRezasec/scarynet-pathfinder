package seed

import "testing"

func TestNormalizeMixedSeedsAndScope(t *testing.T) {
	scope := Scope{
		Organization: "Example Corp",
		Domains:      []string{"example.com"},
		IPs:          []string{"203.0.113.10"},
		CIDRs:        []string{"198.51.100.0/24"},
		ASNs:         []string{"AS64500"},
	}
	doc, err := Normalize([]string{
		"dev.example.com",
		"https://app.example.com/login",
		"203.0.113.10",
		"198.51.100.0/25",
		"AS64500",
		"Example Corp",
		"outside.example.net",
	}, scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Seeds) != 7 {
		t.Fatalf("expected 7 unique seeds, got %d", len(doc.Seeds))
	}
	for i := 0; i < 5; i++ {
		if !doc.Seeds[i].InScope {
			t.Errorf("seed %q should be in scope: %+v", doc.Seeds[i].Input, doc.Seeds[i])
		}
	}
	if doc.Seeds[5].InScope || doc.Seeds[5].Disposition != "requires-verified-scope" {
		t.Errorf("organization label must not authorize discovery: %+v", doc.Seeds[5])
	}
	if doc.Seeds[6].InScope {
		t.Errorf("unapproved domain unexpectedly in scope: %+v", doc.Seeds[6])
	}
}

func TestDomainBoundaryDoesNotAcceptLookalike(t *testing.T) {
	doc, err := Normalize([]string{"example.com.attacker.net"}, Scope{Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Seeds[0].InScope {
		t.Fatal("lookalike domain was incorrectly accepted")
	}
}

func TestRejectMalformedURL(t *testing.T) {
	if _, err := Normalize([]string{"ftp://example.com"}, Scope{}); err == nil {
		t.Fatal("expected unsupported URL scheme to fail")
	}
}

func TestDeduplicatesNormalizedSeeds(t *testing.T) {
	doc, err := Normalize([]string{"EXAMPLE.com", "example.com."}, Scope{Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Seeds) != 1 {
		t.Fatalf("expected one normalized seed, got %d", len(doc.Seeds))
	}
}

func TestNormalizePreservesURLPathAndQuery(t *testing.T) {
	doc, err := Normalize([]string{"https://example.com/instance-123/login?next=%2Fhome#section"}, Scope{Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Seeds) != 1 || !doc.Seeds[0].InScope {
		t.Fatalf("expected one in-scope URL seed: %#v", doc.Seeds)
	}
	want := "https://example.com/instance-123/login?next=%2Fhome"
	if doc.Seeds[0].Normalized != want {
		t.Fatalf("normalized URL = %q, want %q", doc.Seeds[0].Normalized, want)
	}
}

func TestNormalizeRejectsNonDefaultURLPort(t *testing.T) {
	if _, err := Normalize([]string{"https://example.com:8443/admin"}, Scope{Domains: []string{"example.com"}}); err == nil {
		t.Fatal("expected non-default URL port to be rejected")
	}
}

func TestNormalizeRejectsHTTPURL(t *testing.T) {
	if _, err := Normalize([]string{"http://example.com/instance"}, Scope{Domains: []string{"example.com"}}); err == nil {
		t.Fatal("expected HTTP URL to be rejected because passive URL observation requires HTTPS")
	}
}
