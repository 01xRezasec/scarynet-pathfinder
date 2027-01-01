package discovery

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

// BuildGraph converts a local inventory into graph assets with explicit
// provenance. Structural links are retained for topology but excluded from
// attack-path traversal by the analysis engine.
func BuildGraph(inv Inventory, objective string) (model.Document, error) {
	hostID := "host/" + stable(inv.Hostname)
	observedAt := inv.CollectedAt
	doc := model.Document{
		Version: "1",
		Collection: model.Collection{
			Collector:   inv.Collector,
			CollectedAt: observedAt,
			Limitations: append([]string(nil), inv.Limitations...),
		},
		Engagement: model.Engagement{
			Name:  "Local inventory: " + inv.Hostname,
			Scope: "Single-host read-only inventory; not an organization-wide assessment",
		},
		Assets:        []model.Asset{},
		Identities:    []model.Identity{},
		Evidence:      []model.Evidence{},
		Relationships: []model.Relationship{},
		EntryPoints:   []string{hostID},
		Objectives:    []string{},
	}

	addAsset := func(id, name, kind, evidenceKind string, attrs map[string]string) {
		evidenceID := "ev/" + stable(id)
		doc.Assets = append(doc.Assets, model.Asset{
			ID:          id,
			Name:        name,
			Type:        kind,
			Criticality: 1,
			Provenance: model.Provenance{
				Source:     inv.Collector,
				ObservedAt: observedAt,
				Collector:  inv.Collector,
				Method:     "local-read-only-observation",
			},
		})
		doc.Evidence = append(doc.Evidence, model.Evidence{
			ID:         evidenceID,
			Kind:       evidenceKind,
			Source:     inv.Collector,
			ObservedAt: observedAt,
			Collector:  inv.Collector,
			Subject:    id,
			Attributes: attrs,
		})
	}
	addLink := func(from, to, kind string) {
		doc.Relationships = append(doc.Relationships, model.Relationship{
			From:       from,
			To:         to,
			Kind:       kind,
			Confidence: 100,
			Evidence:   []string{"ev/" + stable(to)},
			Notes:      "Observed structural relationship; not an access or exploit transition.",
			Structural: true,
		})
	}

	addAsset(hostID, inv.Hostname, "host", "host-metadata", map[string]string{
		"platform":     inv.Platform,
		"kernel":       inv.Kernel,
		"architecture": inv.Architecture,
	})
	for _, iface := range inv.Interfaces {
		ifID := "interface/" + stable(iface.Name)
		addAsset(ifID, iface.Name, "network-interface", "network-interface", map[string]string{
			"mac":   iface.MAC,
			"flags": strings.Join(iface.Flags, ","),
		})
		addLink(hostID, ifID, "has-interface")
		for _, address := range iface.Addresses {
			ip, network, err := net.ParseCIDR(address)
			if err != nil {
				continue
			}
			ipID := "ip/" + stableIP(ip.String())
			addAsset(ipID, ip.String(), "ip-address", "interface-address", map[string]string{
				"address":   ip.String(),
				"network":   network.String(),
				"interface": iface.Name,
			})
			addLink(ifID, ipID, "assigned-address")
		}
	}
	for index, route := range inv.Routes {
		id := "route/" + strconv.Itoa(index) + "/" + stable(route.Destination)
		addAsset(id, route.Destination, "network-route", "route-entry", map[string]string{
			"destination": route.Destination,
			"gateway":     route.Gateway,
			"interface":   route.Interface,
		})
		addLink(hostID, id, "has-route")
	}
	for _, listener := range inv.Listeners {
		id := fmt.Sprintf("listener/%s/%s/%d", stable(listener.Protocol), stableAddress(listener.Address), listener.Port)
		name := fmt.Sprintf("%s %s:%d", strings.ToUpper(listener.Protocol), listener.Address, listener.Port)
		addAsset(id, name, "listening-service", "socket-listener", map[string]string{
			"protocol": listener.Protocol,
			"address":  listener.Address,
			"port":     strconv.Itoa(int(listener.Port)),
			"state":    listener.State,
		})
		addLink(hostID, id, "hosts-listener")
	}
	for _, process := range inv.Processes {
		id := fmt.Sprintf("process/%d", process.PID)
		addAsset(id, process.Name, "process", "process-metadata", map[string]string{
			"pid":  strconv.Itoa(process.PID),
			"name": process.Name,
		})
		addLink(hostID, id, "runs-process")
	}

	if objective == "" {
		return model.Document{}, fmt.Errorf("an objective asset ID is required; inspect inventory and choose an ID")
	}
	found := false
	for _, asset := range doc.Assets {
		if asset.ID == objective {
			found = true
			break
		}
	}
	if !found {
		return model.Document{}, fmt.Errorf("objective %q is not present in the collected inventory graph", objective)
	}
	doc.Objectives = []string{objective}
	return doc, nil
}

func stable(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// stableIP encodes canonical IP bytes to avoid ambiguous IPv6 identifiers.
func stableIP(value string) string {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return stable(value)
	}
	if addr.Is4() {
		b := addr.As4()
		return "v4-" + hex.EncodeToString(b[:])
	}
	b := addr.As16()
	return "v6-" + hex.EncodeToString(b[:])
}

func stableAddress(value string) string {
	if addr, err := netip.ParseAddr(value); err == nil {
		return stableIP(addr.String())
	}
	return stable(value)
}

// AssetIDs returns stable identifiers users can select as graph objectives.
func AssetIDs(inv Inventory) []string {
	ids := []string{"host/" + stable(inv.Hostname)}
	for _, iface := range inv.Interfaces {
		ids = append(ids, "interface/"+stable(iface.Name))
		for _, address := range iface.Addresses {
			if ip, _, err := net.ParseCIDR(address); err == nil {
				ids = append(ids, "ip/"+stableIP(ip.String()))
			}
		}
	}
	for index, route := range inv.Routes {
		ids = append(ids, "route/"+strconv.Itoa(index)+"/"+stable(route.Destination))
	}
	for _, listener := range inv.Listeners {
		ids = append(ids, fmt.Sprintf("listener/%s/%s/%d", stable(listener.Protocol), stableAddress(listener.Address), listener.Port))
	}
	for _, process := range inv.Processes {
		ids = append(ids, fmt.Sprintf("process/%d", process.PID))
	}
	return ids
}
