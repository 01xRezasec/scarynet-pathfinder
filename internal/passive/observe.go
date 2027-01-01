package passive

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type DomainObservation struct {
	SchemaVersion string           `json:"schema_version"`
	Collector     string           `json:"collector"`
	Domain        string           `json:"domain"`
	ObservedAt    time.Time        `json:"observed_at"`
	DNS           DNSObservation   `json:"dns"`
	TLS           *TLSObservation  `json:"tls,omitempty"`
	HTTP          *HTTPObservation `json:"http,omitempty"`
	Warnings      []string         `json:"warnings,omitempty"`
	Limitations   []string         `json:"limitations"`
}

type DNSObservation struct {
	CNAME     string   `json:"cname,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

type TLSObservation struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	SHA256       string    `json:"sha256"`
	Verified     bool      `json:"verified"`
	Verification string    `json:"verification"`
}

type HTTPObservation struct {
	StatusCode int               `json:"status_code"`
	Protocol   string            `json:"protocol"`
	Headers    map[string]string `json:"headers,omitempty"`
}

type domainResolver interface {
	LookupCNAME(context.Context, string) (string, error)
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

// ObserveDomain performs bounded DNS lookups and one TLS handshake plus one
// HTTP HEAD request against an explicitly approved hostname. It does not
// enumerate subdomains, follow redirects, scan ports, or test vulnerabilities.
func ObserveDomain(ctx context.Context, rawDomain string) (DomainObservation, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDomain)), ".")
	if !validDomain(domain) {
		return DomainObservation{}, fmt.Errorf("invalid domain %q", rawDomain)
	}
	return observeDomain(ctx, domain, net.DefaultResolver, net.DialTimeout, http.DefaultClient)
}

func observeDomain(ctx context.Context, domain string, resolver domainResolver, dial func(string, string, time.Duration) (net.Conn, error), client *http.Client) (DomainObservation, error) {
	now := time.Now().UTC()
	result := DomainObservation{
		SchemaVersion: "1", Collector: "approved-domain-dns-tls-http",
		Domain:     domain,
		ObservedAt: now,
		Warnings:   []string{},
		Limitations: []string{
			"One approved hostname only; no subdomain enumeration or network scanning.",
			"DNS and hosting correlations do not establish asset ownership.",
			"HTTP HEAD response does not assess application security or prove exploitability.",
			"TLS certificate integrity and hostname verification are recorded separately from ownership.",
		},
	}
	cname, err := resolver.LookupCNAME(ctx, domain)
	if err != nil {
		result.Warnings = append(result.Warnings, "DNS CNAME lookup failed: "+err.Error())
	} else if strings.TrimSuffix(strings.ToLower(cname), ".") != domain {
		result.DNS.CNAME = strings.TrimSuffix(strings.ToLower(cname), ".")
	}
	ips, err := resolver.LookupIPAddr(ctx, domain)
	if err != nil {
		result.Warnings = append(result.Warnings, "DNS address lookup failed: "+err.Error())
	} else {
		for _, item := range ips {
			result.DNS.Addresses = append(result.DNS.Addresses, item.IP.String())
		}
		sort.Strings(result.DNS.Addresses)
		result.DNS.Addresses = unique(result.DNS.Addresses)
	}
	if ctx.Err() != nil {
		result.Warnings = append(result.Warnings, "collection context ended before TLS and HTTP observations")
		return result, nil
	}

	conn, tlsErr := dial("tcp", net.JoinHostPort(domain, "443"), 8*time.Second)
	if tlsErr == nil {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
		handshakeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
		handshakeErr := tlsConn.HandshakeContext(handshakeCtx)
		cancel()
		if handshakeErr != nil {
			result.Warnings = append(result.Warnings, "TLS handshake or certificate verification failed: "+handshakeErr.Error())
			_ = tlsConn.Close()
		} else {
			state := tlsConn.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				sum := sha256.Sum256(cert.Raw)
				result.TLS = &TLSObservation{
					Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
					DNSNames: append([]string{}, cert.DNSNames...), NotBefore: cert.NotBefore.UTC(),
					NotAfter: cert.NotAfter.UTC(), SHA256: hex.EncodeToString(sum[:]),
					Verified: true, Verification: "TLS handshake completed with standard certificate and hostname verification",
				}
				sort.Strings(result.TLS.DNSNames)
			}
			_ = tlsConn.Close()
		}
	} else {
		result.Warnings = append(result.Warnings, "TLS connection to approved hostname failed: "+tlsErr.Error())
	}

	if ctx.Err() == nil {
		requestURL := (&url.URL{Scheme: "https", Host: domain, Path: "/"}).String()
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodHead, requestURL, nil)
		if reqErr == nil {
			req.Header.Set("User-Agent", "ScaryNet-PathFinder/1.0")
			safeClient := *client
			safeClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}
			resp, requestErr := safeClient.Do(req)
			if requestErr != nil {
				result.Warnings = append(result.Warnings, "HTTP HEAD request failed: "+requestErr.Error())
			} else {
				headers := map[string]string{}
				for _, key := range []string{"Server", "Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"} {
					if value := resp.Header.Get(key); value != "" {
						headers[key] = value
					}
				}
				result.HTTP = &HTTPObservation{StatusCode: resp.StatusCode, Protocol: resp.Proto, Headers: headers}
				_ = resp.Body.Close()
			}
		}
	}
	result.ObservedAt = time.Now().UTC()
	return result, nil
}

var _ = http.MethodHead
