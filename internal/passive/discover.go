package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	defaultEndpoint   = "https://crt.sh/"
	maxResponseBytes  = 5 << 20
	maxNamesPerDomain = 500
)

type Asset struct {
	Hostname    string    `json:"hostname"`
	Addresses   []string  `json:"addresses,omitempty"`
	Source      string    `json:"source"`
	ObservedAt  time.Time `json:"observed_at"`
	Confidence  int       `json:"confidence"`
	Disposition string    `json:"disposition"`
}

type Result struct {
	SchemaVersion   string    `json:"schema_version"`
	Collector       string    `json:"collector"`
	ApprovedDomains []string  `json:"approved_domains"`
	StartedAt       time.Time `json:"started_at"`
	CompletedAt     time.Time `json:"completed_at"`
	Assets          []Asset   `json:"assets"`
	Warnings        []string  `json:"warnings,omitempty"`
}

type certificateRecord struct {
	NameValue  string `json:"name_value"`
	CommonName string `json:"common_name"`
}

// Discover queries public Certificate Transparency data for explicitly approved
// domains, then resolves only names returned by that source. It never scans ports
// or connects to discovered hosts.
func Discover(ctx context.Context, domains []string) (Result, error) {
	return discover(ctx, domains, http.DefaultClient, defaultEndpoint, net.DefaultResolver)
}

type resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

func discover(ctx context.Context, domains []string, client *http.Client, endpoint string, dns resolver) (Result, error) {
	if len(domains) == 0 {
		return Result{}, fmt.Errorf("at least one explicitly approved domain is required")
	}
	started := time.Now().UTC()
	result := Result{SchemaVersion: "1", Collector: "public-ct+dns", StartedAt: started, ApprovedDomains: []string{}, Assets: []Asset{}, Warnings: []string{}}
	seenDomains := map[string]bool{}
	seenAssets := map[string]bool{}
	for _, raw := range domains {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if !validDomain(domain) {
			return Result{}, fmt.Errorf("invalid approved domain %q", raw)
		}
		if seenDomains[domain] {
			continue
		}
		seenDomains[domain] = true
		result.ApprovedDomains = append(result.ApprovedDomains, domain)
		u, err := url.Parse(endpoint)
		if err != nil {
			return Result{}, fmt.Errorf("invalid CT endpoint: %w", err)
		}
		q := u.Query()
		q.Set("q", "%."+domain)
		q.Set("output", "json")
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return Result{}, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "ScaryNet-PathFinder/1.0")
		resp, err := client.Do(req)
		if err != nil {
			result.Warnings = append(result.Warnings, domain+": CT lookup failed: "+err.Error())
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: CT source returned HTTP %d", domain, resp.StatusCode))
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		resp.Body.Close()
		if readErr != nil {
			result.Warnings = append(result.Warnings, domain+": CT response read failed: "+readErr.Error())
			continue
		}
		if len(body) > maxResponseBytes {
			result.Warnings = append(result.Warnings, domain+": CT response exceeded size limit")
			continue
		}
		var records []certificateRecord
		if err := json.Unmarshal(body, &records); err != nil {
			result.Warnings = append(result.Warnings, domain+": invalid CT response: "+err.Error())
			continue
		}
		names := map[string]bool{}
		for _, record := range records {
			for _, candidate := range append(strings.Split(record.NameValue, "\n"), record.CommonName) {
				name := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), "."), "*.")
				if validDomain(name) && (name == domain || strings.HasSuffix(name, "."+domain)) {
					names[name] = true
				}
				if len(names) >= maxNamesPerDomain {
					break
				}
			}
			if len(names) >= maxNamesPerDomain {
				break
			}
		}
		if len(names) >= maxNamesPerDomain {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: CT name limit reached (%d); inventory may be incomplete", domain, maxNamesPerDomain))
		}
		if len(names) == 0 {
			result.Warnings = append(result.Warnings, domain+": CT source returned no matching in-scope certificate names")
		}
		ordered := make([]string, 0, len(names))
		for name := range names {
			ordered = append(ordered, name)
		}
		sort.Strings(ordered)
		for _, name := range ordered {
			if seenAssets[name] {
				continue
			}
			seenAssets[name] = true
			asset := Asset{Hostname: name, Source: "Certificate Transparency (public)", ObservedAt: time.Now().UTC(), Confidence: 85, Disposition: "observed-in-approved-domain"}
			ips, lookupErr := dns.LookupIPAddr(ctx, name)
			if lookupErr == nil {
				for _, ip := range ips {
					asset.Addresses = append(asset.Addresses, ip.IP.String())
				}
				sort.Strings(asset.Addresses)
				asset.Addresses = unique(asset.Addresses)
				if len(asset.Addresses) > 0 {
					asset.Confidence = 95
				}
			} else {
				result.Warnings = append(result.Warnings, name+": DNS resolution failed: "+lookupErr.Error())
			}
			result.Assets = append(result.Assets, asset)
		}
	}
	result.CompletedAt = time.Now().UTC()
	sort.Slice(result.Assets, func(i, j int) bool { return result.Assets[i].Hostname < result.Assets[j].Hostname })
	if len(result.Assets) == 0 {
		return result, fmt.Errorf("passive discovery produced no in-scope certificate names; check CT availability and review warnings")
	}
	return result, nil
}

func validDomain(value string) bool {
	if len(value) == 0 || len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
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

func unique(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}
