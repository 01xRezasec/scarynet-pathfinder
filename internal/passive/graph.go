package passive

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func BuildGraph(result Result, engagement, entryPoint, objective string) (model.Document, error) {
	if result.SchemaVersion != "1" || strings.TrimSpace(result.Collector) == "" || len(result.Assets) == 0 || len(result.ApprovedDomains) == 0 {
		return model.Document{}, fmt.Errorf("unsupported or incomplete passive inventory")
	}
	if strings.TrimSpace(engagement) == "" || strings.TrimSpace(entryPoint) == "" || strings.TrimSpace(objective) == "" {
		return model.Document{}, fmt.Errorf("engagement name, entry point and objective are required")
	}
	doc := model.Document{
		Version: "1",
		Collection: model.Collection{Collector: result.Collector, CollectedAt: result.CompletedAt, Limitations: []string{
			"Passive Certificate Transparency and DNS observations only; no service access or control relationship was established.",
			"Hostname ownership and hosting-provider responsibility remain unverified.",
			"DNS resolution edges are structural and excluded from attack-path traversal.",
		}},
		Engagement:    model.Engagement{Name: engagement, Scope: "Approved domains: " + strings.Join(result.ApprovedDomains, ", ") + "; passive public CT and DNS observations"},
		Assets:        []model.Asset{},
		Identities:    []model.Identity{},
		Evidence:      []model.Evidence{},
		Relationships: []model.Relationship{},
		EntryPoints:   []string{entryPoint},
		Objectives:    []string{objective},
	}
	assetIDs := map[string]bool{}
	relationships := map[string]bool{}
	for _, observed := range result.Assets {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(observed.Hostname)), ".")
		if !validHostname(host) {
			return model.Document{}, fmt.Errorf("invalid observed hostname %q", observed.Hostname)
		}
		if observed.Confidence < 1 || observed.Confidence > 100 {
			return model.Document{}, fmt.Errorf("hostname %q has invalid confidence", host)
		}
		if !withinApprovedDomain(host, result.ApprovedDomains) {
			return model.Document{}, fmt.Errorf("observed hostname %q is outside the inventory's approved domains", host)
		}
		hostID := "hostname/" + host
		hostEvidence := "ev/" + stableID(hostID)
		if !assetIDs[hostID] {
			doc.Assets = append(doc.Assets, model.Asset{
				ID:          hostID,
				Name:        host,
				Type:        "hostname",
				Criticality: 1,
				Notes:       "Ownership and operational control are unverified; CT presence is not proof of organizational ownership.",
				Provenance: model.Provenance{
					Source:     observed.Source,
					ObservedAt: observed.ObservedAt,
					Collector:  result.Collector,
					Method:     "passive-certificate-transparency",
				},
			})
			doc.Evidence = append(doc.Evidence, model.Evidence{
				ID:         hostEvidence,
				Kind:       "certificate-transparency-name",
				Source:     observed.Source,
				ObservedAt: observed.ObservedAt,
				Collector:  result.Collector,
				Subject:    host,
				Attributes: map[string]string{"confidence": fmt.Sprint(observed.Confidence), "disposition": observed.Disposition},
			})
			assetIDs[hostID] = true
		}
		addresses := append([]string(nil), observed.Addresses...)
		sort.Strings(addresses)
		for _, rawIP := range addresses {
			addr, err := netip.ParseAddr(rawIP)
			if err != nil {
				return model.Document{}, fmt.Errorf("hostname %q contains invalid IP address %q", host, rawIP)
			}
			ipID := ipAssetID(addr)
			if !assetIDs[ipID] {
				evidenceID := "ev/" + stableID(ipID)
				doc.Assets = append(doc.Assets, model.Asset{
					ID:          ipID,
					Name:        addr.String(),
					Type:        "ip-address",
					Criticality: 1,
					Notes:       "Address was returned by DNS for an observed hostname; infrastructure ownership is unverified.",
					Provenance: model.Provenance{
						Source:     "DNS resolution",
						ObservedAt: observed.ObservedAt,
						Collector:  result.Collector,
						Method:     "passive-dns-resolution",
					},
				})
				doc.Evidence = append(doc.Evidence, model.Evidence{
					ID:         evidenceID,
					Kind:       "dns-address-record",
					Source:     "DNS resolution",
					ObservedAt: observed.ObservedAt,
					Collector:  result.Collector,
					Subject:    host,
					Attributes: map[string]string{"address": addr.String()},
				})
				assetIDs[ipID] = true
			}
			edgeKey := hostID + "\x00" + ipID
			if relationships[edgeKey] {
				continue
			}
			relationships[edgeKey] = true
			edgeEvidenceID := "ev/dns/" + stableID(hostID) + "/" + stableID(ipID)
			doc.Evidence = append(doc.Evidence, model.Evidence{
				ID:         edgeEvidenceID,
				Kind:       "dns-resolution-observation",
				Source:     "DNS resolution",
				ObservedAt: observed.ObservedAt,
				Collector:  result.Collector,
				Subject:    host,
				Attributes: map[string]string{"address": addr.String()},
			})
			doc.Relationships = append(doc.Relationships, model.Relationship{
				From:       hostID,
				To:         ipID,
				Kind:       "resolves-to",
				Confidence: observed.Confidence,
				Evidence:   []string{edgeEvidenceID},
				Notes:      "DNS observation only; not evidence of access, control, or an attack transition.",
				Structural: true,
			})
		}
	}
	if !assetIDs[entryPoint] {
		return model.Document{}, fmt.Errorf("entry point %q is not present in passive inventory", entryPoint)
	}
	if !assetIDs[objective] {
		return model.Document{}, fmt.Errorf("objective %q is not present in passive inventory", objective)
	}
	return doc, nil
}

func validHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func ipAssetID(addr netip.Addr) string {
	if addr.Is4() {
		b := addr.As4()
		return "ip/v4-" + hex.EncodeToString(b[:])
	}
	b := addr.As16()
	return "ip/v6-" + hex.EncodeToString(b[:])
}

func stableID(value string) string {
	return hex.EncodeToString([]byte(strings.ToLower(strings.TrimSpace(value))))
}

func withinApprovedDomain(host string, domains []string) bool {
	for _, raw := range domains {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if validHostname(domain) && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	return false
}
