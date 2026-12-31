package discovery

import (
	"testing"
	"time"
)

func TestBuildGraphPreservesProvenanceAndStructuralLinks(t *testing.T) {
	inv := Inventory{
		SchemaVersion: "1", Collector: "test-local", CollectedAt: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
		Hostname: "lab-host", Platform: "Debian", Architecture: "amd64",
		Interfaces: []Interface{{Name: "eth0", Addresses: []string{"192.0.2.10/24"}}},
		Routes:     []Route{}, Listeners: []Listener{{Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "LISTEN"}},
		Processes: []Process{{PID: 10, Name: "nginx"}},
	}
	objective := "listener/tcp/v4-00000000/443"
	doc, err := BuildGraph(inv, objective)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Assets) != 5 {
		t.Fatalf("expected host, interface, IP, listener and process assets; got %d", len(doc.Assets))
	}
	if len(doc.Evidence) != len(doc.Assets) {
		t.Fatalf("expected evidence for every asset, assets=%d evidence=%d", len(doc.Assets), len(doc.Evidence))
	}
	for _, asset := range doc.Assets {
		if asset.Provenance.Collector != "test-local" || !asset.Provenance.ObservedAt.Equal(inv.CollectedAt) {
			t.Fatalf("provenance missing from asset %q: %+v", asset.ID, asset.Provenance)
		}
	}
	for _, rel := range doc.Relationships {
		if !rel.Structural || len(rel.Evidence) == 0 {
			t.Fatalf("relationship must be evidence-backed and structural: %+v", rel)
		}
	}
}

func TestIPv6AssetIDsAreUnambiguous(t *testing.T) {
	inv := Inventory{
		Hostname:   "ipv6-lab",
		Interfaces: []Interface{{Name: "lo", Addresses: []string{"::1/128", "1.0.0.0/32", "fe80::215:5dff:feb5:437d/64"}}},
	}
	ids := AssetIDs(inv)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate asset ID %q", id)
		}
		seen[id] = true
	}
	if !seen["ip/v6-00000000000000000000000000000001"] {
		t.Fatalf("missing canonical IPv6 loopback ID: %#v", ids)
	}
	if !seen["ip/v4-01000000"] {
		t.Fatalf("missing IPv4 ID: %#v", ids)
	}
	if !seen["ip/v6-fe8000000000000002155dfffeb5437d"] {
		t.Fatalf("missing link-local IPv6 ID: %#v", ids)
	}
}

func TestBuildGraphRequiresExistingObjective(t *testing.T) {
	_, err := BuildGraph(Inventory{Collector: "test", Hostname: "host"}, "missing")
	if err == nil {
		t.Fatal("expected unknown objective to fail")
	}
}
