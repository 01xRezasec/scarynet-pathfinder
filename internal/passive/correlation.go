package passive

import (
	"sort"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

// appendSharedAddressCorrelations links hostnames that resolve to the same
// observed address. This is a correlation only, never an access transition.
func appendSharedAddressCorrelations(doc *model.Document) {
	type observation struct {
		host       string
		evidence   string
		confidence int
	}
	byAddress := map[string][]observation{}
	for _, edge := range doc.Relationships {
		if edge.Kind != "resolves-to" || !edge.Structural || len(edge.Evidence) == 0 {
			continue
		}
		byAddress[edge.To] = append(byAddress[edge.To], observation{
			host: edge.From, evidence: edge.Evidence[0], confidence: edge.Confidence,
		})
	}
	existing := map[string]bool{}
	for _, edge := range doc.Relationships {
		existing[edge.From+"|"+edge.To+"|"+edge.Kind] = true
	}
	addresses := make([]string, 0, len(byAddress))
	for address := range byAddress {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	for _, address := range addresses {
		items := byAddress[address]
		sort.Slice(items, func(i, j int) bool { return items[i].host < items[j].host })
		for i := 0; i < len(items); i++ {
			for j := i + 1; j < len(items); j++ {
				a, b := items[i], items[j]
				key := a.host + "|" + b.host + "|shares-address"
				if existing[key] {
					continue
				}
				confidence := a.confidence
				if b.confidence < confidence {
					confidence = b.confidence
				}
				doc.Relationships = append(doc.Relationships, model.Relationship{
					From: a.host, To: b.host, Kind: "shares-address", Confidence: confidence,
					Evidence:   []string{a.evidence, b.evidence},
					Notes:      "Both hostnames resolved to the same observed address. This may indicate shared hosting and does not establish common ownership or access.",
					Structural: true,
				})
				existing[key] = true
			}
		}
	}
}
