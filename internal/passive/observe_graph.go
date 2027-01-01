package passive

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

// ImportDomainObservations adds approved-host DNS, TLS and HTTP observations to
// an existing graph. It creates evidence records and structural DNS edges only;
// it never creates access or attack-path transitions.
func ImportDomainObservations(doc *model.Document, observations []DomainObservation) error {
	if doc == nil || len(observations) == 0 {
		return fmt.Errorf("graph and at least one domain observation are required")
	}

	assets := make(map[string]model.Asset, len(doc.Assets))
	for _, asset := range doc.Assets {
		assets[asset.ID] = asset
	}
	// Validate the entire batch before mutating the graph.
	for _, observation := range observations {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(observation.Domain)), ".")
		if observation.SchemaVersion != "1" || observation.Collector != "approved-domain-dns-tls-http" || !validHostname(domain) || observation.ObservedAt.IsZero() {
			return fmt.Errorf("invalid or unsupported observation for domain %q", observation.Domain)
		}
		host, ok := assets["hostname/"+domain]
		if !ok || host.Type != "hostname" {
			return fmt.Errorf("observed domain %q is not present in the imported approved-scope graph", domain)
		}
		if observation.TLS != nil && strings.TrimSpace(observation.TLS.SHA256) == "" {
			return fmt.Errorf("TLS observation for %q has no certificate fingerprint", domain)
		}
		for _, raw := range observation.DNS.Addresses {
			if _, err := netip.ParseAddr(raw); err != nil {
				return fmt.Errorf("domain %q contains invalid observed address %q", domain, raw)
			}
		}
	}

	evidenceIDs := make(map[string]bool, len(doc.Evidence))
	for _, evidence := range doc.Evidence {
		evidenceIDs[evidence.ID] = true
	}
	edgeIDs := make(map[string]bool, len(doc.Relationships))
	for _, edge := range doc.Relationships {
		edgeIDs[edge.From+"\x00"+edge.To+"\x00"+edge.Kind] = true
	}
	addEvidence := func(e model.Evidence) {
		if !evidenceIDs[e.ID] {
			doc.Evidence = append(doc.Evidence, e)
			evidenceIDs[e.ID] = true
		}
	}

	for _, observation := range observations {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(observation.Domain)), ".")
		hostID := "hostname/" + domain
		addresses := append([]string(nil), observation.DNS.Addresses...)
		sort.Strings(addresses)
		for _, raw := range addresses {
			addr, _ := netip.ParseAddr(raw) // validated above
			ipID := ipAssetID(addr)
			if _, exists := assets[ipID]; !exists {
				assets[ipID] = model.Asset{
					ID: ipID, Name: addr.String(), Type: "ip-address", Criticality: 1,
					External:   true,
					Notes:      "Observed through DNS for an approved hostname. Address ownership and operational control are unverified.",
					Provenance: model.Provenance{Source: "DNS resolution", ObservedAt: observation.ObservedAt, Collector: observation.Collector, Method: "approved-domain-observation"},
				}
				doc.Assets = append(doc.Assets, assets[ipID])
			}
			evidenceID := "ev/observation/dns/" + stableID(domain+"/"+addr.String()+"/"+observation.ObservedAt.UTC().Format(time.RFC3339Nano))
			addEvidence(model.Evidence{
				ID: evidenceID, Kind: "dns-address-observation", Source: "DNS resolver",
				ObservedAt: observation.ObservedAt, Collector: observation.Collector,
				Subject: domain, Attributes: map[string]string{"address": addr.String(), "ownership": "unverified"},
			})
			edgeKey := hostID + "\x00" + ipID + "\x00resolves-to"
			if !edgeIDs[edgeKey] {
				doc.Relationships = append(doc.Relationships, model.Relationship{
					From: hostID, To: ipID, Kind: "resolves-to", Confidence: 100,
					Evidence:   []string{evidenceID},
					Notes:      "Observed DNS resolution only. This structural relationship does not establish ownership, access, or an attack transition.",
					Structural: true,
				})
				edgeIDs[edgeKey] = true
			}
		}
		if observation.TLS != nil {
			tls := observation.TLS
			addEvidence(model.Evidence{
				ID:   "ev/observation/tls/" + stableID(domain+"/"+tls.SHA256+"/"+observation.ObservedAt.UTC().Format(time.RFC3339Nano)),
				Kind: "tls-certificate-observation", Source: "TLS handshake", ObservedAt: observation.ObservedAt,
				Collector: observation.Collector, Subject: domain,
				Attributes: map[string]string{
					"subject": tls.Subject, "issuer": tls.Issuer, "dns_names": strings.Join(tls.DNSNames, ","),
					"not_before": tls.NotBefore.UTC().Format(time.RFC3339), "not_after": tls.NotAfter.UTC().Format(time.RFC3339),
					"sha256": tls.SHA256, "verified": fmt.Sprint(tls.Verified), "verification": tls.Verification,
					"ownership": "unverified",
				},
			})
		}
		if observation.HTTP != nil {
			attrs := map[string]string{"status_code": fmt.Sprint(observation.HTTP.StatusCode), "protocol": observation.HTTP.Protocol, "target_url": observation.TargetURL}
			for key, value := range observation.HTTP.Headers {
				attrs["header:"+key] = value
			}
			addEvidence(model.Evidence{
				ID:   "ev/observation/http/" + stableID(domain+"/"+fmt.Sprint(observation.HTTP.StatusCode)+"/"+observation.ObservedAt.UTC().Format(time.RFC3339Nano)),
				Kind: "http-response-observation", Source: "HTTPS HEAD", ObservedAt: observation.ObservedAt,
				Collector: observation.Collector, Subject: domain, Attributes: attrs,
			})
		}
	}

	sort.Slice(doc.Assets, func(i, j int) bool { return doc.Assets[i].ID < doc.Assets[j].ID })
	sort.Slice(doc.Evidence, func(i, j int) bool { return doc.Evidence[i].ID < doc.Evidence[j].ID })
	doc.Collection.Collector = strings.Trim(strings.TrimSpace(doc.Collection.Collector)+"+approved-domain-dns-tls-http", "+")
	for _, observation := range observations {
		if observation.ObservedAt.After(doc.Collection.CollectedAt) {
			doc.Collection.CollectedAt = observation.ObservedAt
		}
		for _, limitation := range observation.Limitations {
			if !containsString(doc.Collection.Limitations, limitation) {
				doc.Collection.Limitations = append(doc.Collection.Limitations, limitation)
			}
		}
		for _, warning := range observation.Warnings {
			doc.Collection.Limitations = append(doc.Collection.Limitations, "Observation warning: "+warning)
		}
	}
	return nil
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
