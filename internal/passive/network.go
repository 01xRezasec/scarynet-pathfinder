package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	seedpkg "github.com/01xRezasec/scarynet-pathfinder/internal/seed"
)

const (
	rdapEndpoint       = "https://rdap.org/ip/"
	maxNetworkResponse = 5 << 20
	maxASNPrefixes     = 1000
)

var ripeStatEndpoint = "https://stat.ripe.net/data/announced-prefixes/data.json"

type NetworkAsset struct {
	Value       string            `json:"value"`
	Kind        string            `json:"kind"`
	Source      string            `json:"source"`
	ObservedAt  time.Time         `json:"observed_at"`
	Confidence  int               `json:"confidence"`
	Disposition string            `json:"disposition"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

type NetworkResult struct {
	SchemaVersion string         `json:"schema_version"`
	Collector     string         `json:"collector"`
	StartedAt     time.Time      `json:"started_at"`
	CompletedAt   time.Time      `json:"completed_at"`
	ApprovedSeeds []string       `json:"approved_seeds"`
	Assets        []NetworkAsset `json:"assets"`
	Warnings      []string       `json:"warnings,omitempty"`
}

type rdapResponse struct {
	Name         string `json:"name"`
	Handle       string `json:"handle"`
	StartAddress string `json:"startAddress"`
	EndAddress   string `json:"endAddress"`
	Country      string `json:"country"`
	Type         string `json:"type"`
}

type ripeResponse struct {
	Data struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	} `json:"data"`
}

// DiscoverNetwork enriches explicitly approved IP, CIDR and ASN seeds using
// public RDAP and routing-registry data. It never enumerates CIDR hosts or
// contacts addresses belonging to the assessed organization.
func DiscoverNetwork(ctx context.Context, items []seedpkg.Item) (NetworkResult, error) {
	result := NetworkResult{
		SchemaVersion: "1",
		Collector:     "public-rdap+ripe-stat",
		StartedAt:     time.Now().UTC(),
		ApprovedSeeds: []string{},
		Assets:        []NetworkAsset{},
		Warnings:      []string{},
	}
	client := &http.Client{Timeout: 20 * time.Second}
	seen := map[string]bool{}
	for _, item := range items {
		if !item.InScope {
			continue
		}
		if item.Kind != "ip" && item.Kind != "cidr" && item.Kind != "asn" {
			continue
		}
		key := item.Kind + ":" + item.Normalized
		if seen[key] {
			continue
		}
		seen[key] = true
		result.ApprovedSeeds = append(result.ApprovedSeeds, key)
		now := time.Now().UTC()
		result.Assets = append(result.Assets, NetworkAsset{
			Value:       item.Normalized,
			Kind:        item.Kind,
			Source:      "operator-approved-scope",
			ObservedAt:  now,
			Confidence:  100,
			Disposition: "observed-in-approved-scope",
		})
		switch item.Kind {
		case "ip":
			if err := enrichRDAP(ctx, client, item.Normalized, &result); err != nil {
				result.Warnings = append(result.Warnings, item.Normalized+": RDAP lookup failed: "+err.Error())
			}
		case "cidr":
			prefix, err := netip.ParsePrefix(item.Normalized)
			if err != nil {
				return NetworkResult{}, fmt.Errorf("invalid normalized CIDR %q: %w", item.Normalized, err)
			}
			if err := enrichRDAP(ctx, client, prefix.Addr().String(), &result); err != nil {
				result.Warnings = append(result.Warnings, item.Normalized+": RDAP network context unavailable: "+err.Error())
			}
		case "asn":
			if err := discoverASNPrefixes(ctx, client, item.Normalized, &result); err != nil {
				result.Warnings = append(result.Warnings, item.Normalized+": announced-prefix lookup failed: "+err.Error())
			}
		}
	}
	result.CompletedAt = time.Now().UTC()
	sort.Strings(result.ApprovedSeeds)
	sort.Slice(result.Assets, func(i, j int) bool {
		if result.Assets[i].Kind == result.Assets[j].Kind {
			return result.Assets[i].Value < result.Assets[j].Value
		}
		return result.Assets[i].Kind < result.Assets[j].Kind
	})
	if len(result.ApprovedSeeds) == 0 {
		return result, fmt.Errorf("no in-scope IP, CIDR or ASN seeds; verify explicit network scope")
	}
	return result, nil
}

func enrichRDAP(ctx context.Context, client *http.Client, address string, result *NetworkResult) error {
	endpoint := rdapEndpoint + url.PathEscape(address)
	body, err := getBounded(ctx, client, endpoint)
	if err != nil {
		return err
	}
	var record rdapResponse
	if err := json.Unmarshal(body, &record); err != nil {
		return fmt.Errorf("invalid RDAP response: %w", err)
	}
	attrs := map[string]string{}
	for key, value := range map[string]string{
		"name":          record.Name,
		"handle":        record.Handle,
		"start_address": record.StartAddress,
		"end_address":   record.EndAddress,
		"country":       record.Country,
		"network_type":  record.Type,
	} {
		if strings.TrimSpace(value) != "" {
			attrs[key] = value
		}
	}
	if len(attrs) > 0 {
		result.Assets = append(result.Assets, NetworkAsset{
			Value:       address,
			Kind:        "rdap-network-context",
			Source:      "RDAP",
			ObservedAt:  time.Now().UTC(),
			Confidence:  80,
			Disposition: "correlated-registration-data-not-ownership-proof",
			Attributes:  attrs,
		})
	}
	return nil
}

func discoverASNPrefixes(ctx context.Context, client *http.Client, asn string, result *NetworkResult) error {
	u, err := url.Parse(ripeStatEndpoint)
	if err != nil {
		return err
	}
	query := u.Query()
	query.Set("resource", asn)
	u.RawQuery = query.Encode()
	body, err := getBounded(ctx, client, u.String())
	if err != nil {
		return err
	}
	var response ripeResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return fmt.Errorf("invalid routing data response: %w", err)
	}
	seen := map[string]bool{}
	count := 0
	for _, item := range response.Data.Prefixes {
		prefix, parseErr := netip.ParsePrefix(item.Prefix)
		if parseErr != nil {
			continue
		}
		value := prefix.Masked().String()
		if seen[value] {
			continue
		}
		seen[value] = true
		count++
		if count > maxASNPrefixes {
			result.Warnings = append(result.Warnings, asn+": prefix result limit reached; inventory may be incomplete")
			break
		}
		result.Assets = append(result.Assets, NetworkAsset{
			Value:       value,
			Kind:        "announced-prefix",
			Source:      "RIPEstat announced-prefixes",
			ObservedAt:  time.Now().UTC(),
			Confidence:  70,
			Disposition: "correlated-third-party-review-required",
			Attributes:  map[string]string{"origin_asn": asn, "ownership": "unverified"},
		})
	}
	return nil
}

func getBounded(ctx context.Context, client *http.Client, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ScaryNet-PathFinder/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("source returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNetworkResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxNetworkResponse {
		return nil, fmt.Errorf("response exceeded %d-byte limit", maxNetworkResponse)
	}
	return body, nil
}
