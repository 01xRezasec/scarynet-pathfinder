package passive

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

// BuildGraph converts a domain/CT inventory into an engagement graph.
func BuildGraph(result Result, engagement, entryPoint, objective string) (model.Document, error) {
	return BuildCombinedGraph(result, NetworkResult{}, engagement, entryPoint, objective)
}

// BuildCombinedGraph merges domain observations and optional network registration
// context into one graph. ASN-announced prefixes remain structural, external,
// review-required observations and are never attack-path transitions.
func BuildCombinedGraph(domain Result, network NetworkResult, engagement, entryPoint, objective string) (model.Document, error) {
	doc, err := buildPassiveGraph(domain, engagement, entryPoint, objective)
	if err != nil {
		return model.Document{}, err
	}
	if err := appendNetworkObservations(&doc, network); err != nil {
		return model.Document{}, err
	}
	appendCIDRContainmentCorrelations(&doc, network)
	appendSharedAddressCorrelations(&doc)
	ids := make(map[string]bool, len(doc.Assets)+len(doc.Identities))
	for _, asset := range doc.Assets {
		ids[asset.ID] = true
	}
	for _, identity := range doc.Identities {
		ids[identity.ID] = true
	}
	if !ids[entryPoint] {
		return model.Document{}, fmt.Errorf("entry point %q is not present in combined discovery inventory", entryPoint)
	}
	if !ids[objective] {
		return model.Document{}, fmt.Errorf("objective %q is not present in combined discovery inventory", objective)
	}
	doc.Collection.Limitations = append(doc.Collection.Limitations,
		"Network registration and ASN routing observations are contextual only; they do not establish ownership or authorization.",
		"ASN-announced prefixes are external review candidates and remain excluded from attack-path traversal.",
	)
	if network.Collector != "" {
		doc.Collection.Collector += "+" + network.Collector
		if network.CompletedAt.After(doc.Collection.CollectedAt) {
			doc.Collection.CollectedAt = network.CompletedAt
		}
	}
	return doc, nil
}

func appendNetworkObservations(doc *model.Document, result NetworkResult) error {
	if result.SchemaVersion == "" && len(result.Assets) == 0 && len(result.ApprovedSeeds) == 0 {
		return nil
	}
	if result.SchemaVersion != "1" || strings.TrimSpace(result.Collector) == "" || len(result.ApprovedSeeds) == 0 {
		return fmt.Errorf("unsupported or incomplete network inventory")
	}
	approved := make(map[string]string, len(result.ApprovedSeeds))
	for _, seed := range result.ApprovedSeeds {
		kind, value, ok := strings.Cut(seed, ":")
		if !ok || value == "" {
			return fmt.Errorf("invalid approved network seed %q", seed)
		}
		key := kind + ":" + value
		if _, exists := approved[key]; exists {
			return fmt.Errorf("duplicate approved network seed %q", key)
		}
		approved[key] = networkSeedAssetID(kind, value)
	}
	assetIDs := make(map[string]bool, len(doc.Assets))
	for _, asset := range doc.Assets {
		assetIDs[asset.ID] = true
	}
	evidenceIDs := make(map[string]bool, len(doc.Evidence))
	for _, evidence := range doc.Evidence {
		evidenceIDs[evidence.ID] = true
	}
	relationshipIDs := make(map[string]bool)
	for _, edge := range doc.Relationships {
		relationshipIDs[edge.From+"\x00"+edge.To+"\x00"+edge.Kind] = true
	}
	addAsset := func(asset model.Asset) {
		if !assetIDs[asset.ID] {
			doc.Assets = append(doc.Assets, asset)
			assetIDs[asset.ID] = true
		}
	}
	addEvidence := func(evidence model.Evidence) {
		if !evidenceIDs[evidence.ID] {
			doc.Evidence = append(doc.Evidence, evidence)
			evidenceIDs[evidence.ID] = true
		}
	}
	for _, key := range sortedKeys(approved) {
		kind, value, _ := strings.Cut(key, ":")
		id := approved[key]
		switch kind {
		case "ip":
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return fmt.Errorf("invalid approved IP seed %q", value)
			}
			addAsset(model.Asset{ID: id, Name: addr.String(), Type: "ip-address", Criticality: 1, Notes: "Explicitly approved network seed; approval applies only to this exact address."})
		case "cidr":
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix.Masked().String() != value {
				return fmt.Errorf("invalid approved CIDR seed %q", value)
			}
			addAsset(model.Asset{ID: id, Name: prefix.String(), Type: "network-range", Criticality: 1, Notes: "Explicitly approved range seed; discovery does not enumerate its addresses."})
		case "asn":
			if !strings.HasPrefix(strings.ToUpper(value), "AS") {
				return fmt.Errorf("invalid approved ASN seed %q", value)
			}
			addAsset(model.Asset{ID: id, Name: strings.ToUpper(value), Type: "autonomous-system", Criticality: 1, Notes: "Explicitly approved ASN seed; announced prefixes are not automatically approved targets."})
		default:
			return fmt.Errorf("unsupported approved network seed kind %q", kind)
		}
	}
	for _, observed := range result.Assets {
		switch observed.Kind {
		case "rdap-network-context":
			subjectID := ""
			addr, err := netip.ParseAddr(observed.Value)
			if err != nil {
				return fmt.Errorf("invalid RDAP address %q", observed.Value)
			}
			for key, id := range approved {
				kind, value, _ := strings.Cut(key, ":")
				switch kind {
				case "ip":
					if value == addr.String() {
						subjectID = id
					}
				case "cidr":
					prefix, parseErr := netip.ParsePrefix(value)
					if parseErr == nil && prefix.Contains(addr) {
						subjectID = id
					}
				}
				if subjectID != "" {
					break
				}
			}
			if subjectID == "" {
				return fmt.Errorf("RDAP observation %q is not attributable to an approved IP or CIDR seed", observed.Value)
			}
			attrs := copyAttributes(observed.Attributes)
			attrs["confidence"] = fmt.Sprint(observed.Confidence)
			attrs["disposition"] = observed.Disposition
			addEvidence(model.Evidence{
				ID:         networkEvidenceID("rdap", subjectID, observed),
				Kind:       "rdap-registration-context",
				Source:     observed.Source,
				ObservedAt: observed.ObservedAt,
				Collector:  result.Collector,
				Subject:    observed.Value,
				Attributes: attrs,
			})
		case "announced-prefix":
			prefix, err := netip.ParsePrefix(observed.Value)
			if err != nil || prefix.Masked().String() != observed.Value {
				return fmt.Errorf("invalid announced prefix %q", observed.Value)
			}
			asn := strings.ToUpper(strings.TrimSpace(observed.Attributes["origin_asn"]))
			asnID, ok := approved["asn:"+asn]
			if !ok {
				return fmt.Errorf("announced prefix %q references unapproved ASN %q", observed.Value, asn)
			}
			prefixID := "network/prefix/" + stableID(prefix.String())
			addAsset(model.Asset{
				ID: prefixID, Name: prefix.String(), Type: "announced-network-prefix", Criticality: 1, External: true,
				Notes:      "Correlated from public routing data. Ownership is unverified; separate authorization review is required before assessment.",
				Provenance: model.Provenance{Source: observed.Source, ObservedAt: observed.ObservedAt, Collector: result.Collector, Method: "public-asn-announced-prefix"},
			})
			attrs := copyAttributes(observed.Attributes)
			attrs["confidence"] = fmt.Sprint(observed.Confidence)
			attrs["disposition"] = observed.Disposition
			evidenceID := networkEvidenceID("announced-prefix", prefixID, observed)
			addEvidence(model.Evidence{ID: evidenceID, Kind: "asn-announced-prefix", Source: observed.Source, ObservedAt: observed.ObservedAt, Collector: result.Collector, Subject: observed.Value, Attributes: attrs})
			edgeKey := asnID + "\x00" + prefixID + "\x00announces-prefix"
			if !relationshipIDs[edgeKey] {
				doc.Relationships = append(doc.Relationships, model.Relationship{
					From: asnID, To: prefixID, Kind: "announces-prefix", Confidence: observed.Confidence,
					Evidence: []string{evidenceID}, Notes: "Routing correlation only; this prefix is not authorized by the ASN seed.",
					Structural: true,
				})
				relationshipIDs[edgeKey] = true
			}
		case "ip", "cidr", "asn":
			key := observed.Kind + ":" + observed.Value
			if _, ok := approved[key]; !ok {
				return fmt.Errorf("network inventory contains unapproved seed %q", key)
			}
		default:
			return fmt.Errorf("unsupported network observation kind %q", observed.Kind)
		}
	}
	sort.Slice(doc.Assets, func(i, j int) bool { return doc.Assets[i].ID < doc.Assets[j].ID })
	sort.Slice(doc.Evidence, func(i, j int) bool { return doc.Evidence[i].ID < doc.Evidence[j].ID })
	return nil
}

func networkSeedAssetID(kind, value string) string {
	switch kind {
	case "ip":
		if addr, err := netip.ParseAddr(value); err == nil {
			return ipAssetID(addr)
		}
	case "cidr":
		return "network/cidr/" + stableID(value)
	case "asn":
		return "network/asn/" + strings.ToLower(value)
	}
	return "network/invalid/" + stableID(kind+":"+value)
}

func networkEvidenceID(kind, subject string, observed NetworkAsset) string {
	return "ev/network/" + stableID(kind+"/"+subject+"/"+observed.Source+"/"+observed.ObservedAt.UTC().Format(time.RFC3339Nano))
}

func copyAttributes(source map[string]string) map[string]string {
	result := make(map[string]string, len(source)+2)
	for key, value := range source {
		result[key] = value
	}
	return result
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func appendCIDRContainmentCorrelations(doc *model.Document, result NetworkResult) {
	if result.Collector == "" {
		return
	}
	observedEvidence := map[string]string{}
	for _, evidence := range doc.Evidence {
		switch evidence.Kind {
		case "dns-address-record":
			if address := evidence.Attributes["address"]; address != "" && observedEvidence[address] == "" {
				observedEvidence[address] = evidence.ID
			}
		case "rdap-registration-context":
			if address := evidence.Subject; address != "" && observedEvidence[address] == "" {
				observedEvidence[address] = evidence.ID
			}
		}
	}
	assets := map[string]model.Asset{}
	for _, asset := range doc.Assets {
		assets[asset.ID] = asset
	}
	edges := map[string]bool{}
	for _, edge := range doc.Relationships {
		edges[edge.From+"|"+edge.To+"|"+edge.Kind] = true
	}
	evidenceIDs := map[string]bool{}
	for _, evidence := range doc.Evidence {
		evidenceIDs[evidence.ID] = true
	}
	for _, seed := range result.ApprovedSeeds {
		kind, value, ok := strings.Cut(seed, ":")
		if !ok || kind != "cidr" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Masked().String() != value {
			continue
		}
		cidrID := networkSeedAssetID("cidr", value)
		if _, exists := assets[cidrID]; !exists {
			continue
		}
		scopeEvidenceID := "ev/scope/cidr/" + stableID(value)
		if !evidenceIDs[scopeEvidenceID] {
			doc.Evidence = append(doc.Evidence, model.Evidence{
				ID: scopeEvidenceID, Kind: "approved-scope-cidr", Source: "operator-approved-scope",
				ObservedAt: result.CompletedAt, Collector: result.Collector, Subject: value,
				Attributes: map[string]string{"scope": "explicitly-approved"},
			})
			evidenceIDs[scopeEvidenceID] = true
		}
		for _, asset := range doc.Assets {
			if asset.Type != "ip-address" {
				continue
			}
			address, err := netip.ParseAddr(asset.Name)
			if err != nil || !prefix.Contains(address) {
				continue
			}
			observationID := observedEvidence[address.String()]
			if observationID == "" {
				continue
			}
			key := asset.ID + "|" + cidrID + "|within-network-prefix"
			if edges[key] {
				continue
			}
			doc.Relationships = append(doc.Relationships, model.Relationship{
				From: asset.ID, To: cidrID, Kind: "within-network-prefix", Confidence: 100,
				Evidence:   []string{observationID, scopeEvidenceID},
				Notes:      "The observed IP address falls within an explicitly approved CIDR. This is deterministic scope correlation, not proof of access or ownership.",
				Structural: true,
			})
			edges[key] = true
		}
	}
}
