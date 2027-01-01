package seed

import (
	"bufio"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
)

type Scope struct {
	Organization string   `json:"organization,omitempty"`
	Domains      []string `json:"approved_domains,omitempty"`
	IPs          []string `json:"approved_ips,omitempty"`
	CIDRs        []string `json:"approved_cidrs,omitempty"`
	ASNs         []string `json:"approved_asns,omitempty"`
}

type Item struct {
	Input       string `json:"input"`
	Kind        string `json:"kind"`
	Normalized  string `json:"normalized"`
	InScope     bool   `json:"in_scope"`
	Disposition string `json:"disposition"`
	Reason      string `json:"reason"`
}

type Document struct {
	SchemaVersion string   `json:"schema_version"`
	Organization  string   `json:"organization,omitempty"`
	Seeds         []Item   `json:"seeds"`
	Policy        []string `json:"policy"`
}

var asnPattern = regexp.MustCompile(`(?i)^AS([0-9]{1,10})$`)

func LoadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open seed input: %w", err)
	}
	defer f.Close()

	var values []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024), 1024*1024)
	for scanner.Scan() {
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		values = append(values, value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read seed input: %w", err)
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("seed input contains no values")
	}
	return values, nil
}

func Normalize(values []string, scope Scope) (Document, error) {
	if len(values) == 0 {
		return Document{}, fmt.Errorf("at least one seed is required")
	}

	doc := Document{
		SchemaVersion: "1",
		Organization:  strings.TrimSpace(scope.Organization),
		Seeds:         []Item{},
		Policy: []string{
			"Seeds are starting points, not proof of ownership.",
			"Only explicitly approved domains, IPs, CIDRs, and ASNs are in scope.",
			"Organization-name seeds require separately verified domains or network ranges.",
			"Out-of-scope and unverified items must not be queried or actively assessed.",
			"Third-party and inferred assets remain separate until ownership is confirmed.",
		},
	}

	seen := map[string]bool{}
	for _, raw := range values {
		item, err := classify(raw)
		if err != nil {
			return Document{}, fmt.Errorf("seed %q: %w", raw, err)
		}
		key := item.Kind + ":" + item.Normalized
		if seen[key] {
			continue
		}
		seen[key] = true

		item.InScope, item.Reason = inScope(item, scope)
		switch {
		case item.Kind == "organization":
			item.Disposition = "requires-verified-scope"
		case item.InScope:
			item.Disposition = "eligible-for-approved-passive-collection"
		default:
			item.Disposition = "out-of-scope"
		}
		doc.Seeds = append(doc.Seeds, item)
	}
	return doc, nil
}

func classify(raw string) (Item, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return Item{}, fmt.Errorf("empty value")
	}

	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return Item{}, fmt.Errorf("URL must be an absolute HTTP(S) URL")
		}
		if u.User != nil {
			return Item{}, fmt.Errorf("URL user information is not supported")
		}
		u.Scheme = strings.ToLower(u.Scheme)
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			host = addr.String()
		} else if !validDomain(host) {
			return Item{}, fmt.Errorf("invalid URL hostname")
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if port := u.Port(); port != "" {
			if (u.Scheme == "https" && port != "443") || (u.Scheme == "http" && port != "80") {
				return Item{}, fmt.Errorf("non-default URL ports are not supported")
			}
		}
		u.Host = host
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		return Item{
			Input:      value,
			Kind:       "url",
			Normalized: u.String(),
		}, nil
	}

	if addr, err := netip.ParseAddr(value); err == nil {
		return Item{Input: value, Kind: "ip", Normalized: addr.String()}, nil
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return Item{Input: value, Kind: "cidr", Normalized: prefix.Masked().String()}, nil
	}
	if match := asnPattern.FindStringSubmatch(value); match != nil {
		return Item{Input: value, Kind: "asn", Normalized: "AS" + match[1]}, nil
	}

	domain := strings.TrimSuffix(strings.ToLower(value), ".")
	if validDomain(domain) {
		return Item{Input: value, Kind: "domain", Normalized: domain}, nil
	}
	if strings.ContainsAny(value, "/\\") || len(value) > 200 {
		return Item{}, fmt.Errorf("unsupported seed; expected domain, IP, CIDR, ASN, URL, or organization name")
	}
	return Item{Input: value, Kind: "organization", Normalized: value}, nil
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

func inScope(item Item, scope Scope) (bool, string) {
	switch item.Kind {
	case "organization":
		if scope.Organization != "" && strings.EqualFold(item.Normalized, strings.TrimSpace(scope.Organization)) {
			return false, "organization label matches, but a name alone does not authorize asset discovery"
		}
		return false, "organization name is not an authorization boundary; add verified domains or network ranges"

	case "domain", "url":
		host := item.Normalized
		if item.Kind == "url" {
			u, _ := url.Parse(host)
			host = u.Hostname()
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			for _, raw := range scope.IPs {
				if approved, parseErr := netip.ParseAddr(strings.TrimSpace(raw)); parseErr == nil && approved == addr {
					return true, "URL host exactly matches an approved IP"
				}
			}
			for _, raw := range scope.CIDRs {
				if prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(raw)); parseErr == nil && prefix.Contains(addr) {
					return true, "URL host is contained in an approved CIDR"
				}
			}
			return false, "URL IP host is not covered by an approved IP or CIDR"
		}
		for _, raw := range scope.Domains {
			approved := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
			if validDomain(approved) && (host == approved || strings.HasSuffix(host, "."+approved)) {
				return true, "hostname is within an explicitly approved domain"
			}
		}
		return false, "hostname is not covered by an approved domain"

	case "ip":
		addr, _ := netip.ParseAddr(item.Normalized)
		for _, raw := range scope.IPs {
			if approved, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && approved == addr {
				return true, "IP exactly matches an approved address"
			}
		}
		for _, raw := range scope.CIDRs {
			if prefix, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && prefix.Contains(addr) {
				return true, "IP is contained in an approved CIDR"
			}
		}
		return false, "IP is not covered by an approved IP or CIDR"

	case "cidr":
		prefix, _ := netip.ParsePrefix(item.Normalized)
		for _, raw := range scope.CIDRs {
			if approved, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil &&
				approved.Bits() <= prefix.Bits() && approved.Contains(prefix.Addr()) {
				return true, "CIDR is contained in an approved CIDR"
			}
		}
		return false, "CIDR is not contained in an approved CIDR"

	case "asn":
		for _, raw := range scope.ASNs {
			if strings.EqualFold(strings.TrimSpace(raw), item.Normalized) {
				return true, "ASN exactly matches an approved ASN"
			}
		}
		return false, "ASN is not explicitly approved"
	}
	return false, "unsupported seed type"
}
