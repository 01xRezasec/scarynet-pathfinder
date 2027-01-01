package discovery

import (
	"encoding/json"
	"testing"
)

func TestInventoryJSONShape(t *testing.T) {
	inv := Inventory{
		SchemaVersion: "1",
		Collector:     "test",
		Hostname:      "host-1",
		Platform:      "Linux",
		Architecture:  "amd64",
		Interfaces:    []Interface{{Name: "lo", Addresses: []string{"127.0.0.1/8"}}},
		Routes:        []Route{},
		Listeners:     []Listener{},
		Processes:     []Process{},
		Limitations:   []string{"local-only"},
	}
	data, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Inventory
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != "1" || decoded.Interfaces[0].Name != "lo" {
		t.Fatalf("unexpected round trip: %+v", decoded)
	}
}

func TestCollectLocalLinuxInventory(t *testing.T) {
	inv, err := Collect()
	if err != nil {
		t.Fatal(err)
	}
	if inv.SchemaVersion != "1" || inv.Collector != "linux-local-read-only" {
		t.Fatalf("unexpected collector metadata: %+v", inv)
	}
	if inv.Hostname == "" || inv.Platform == "" || inv.Architecture == "" {
		t.Fatalf("missing host metadata: %+v", inv)
	}
	if len(inv.Limitations) == 0 {
		t.Fatal("expected explicit collection limitations")
	}
}
