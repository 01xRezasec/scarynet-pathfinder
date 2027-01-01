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
	TargetURL     string           `json:"target_url"`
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

// ObserveDomain performs bounded observations against the root path of an
// explicitly approved hostname. It does not enumerate, scan, or test vulnerabilities.
func ObserveDomain(ctx context.Context, rawDomain string) (DomainObservation, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDomain)), ".")
	if !validDomain(domain) {
		return DomainObservation{}, fmt.Errorf("invalid domain %q", rawDomain)
	}
	return observeTarget(ctx, "https://"+domain+"/", net.DefaultResolver, net.DialTimeout, http.DefaultClient)
}

// ObserveURL performs bounded DNS/TLS observations for the approved hostname and
// one HTTP HEAD request to the exact HTTPS URL path. Redirects are never followed.
func ObserveURL(ctx context.Context, rawTargetURL string) (DomainObservation, error) {
	u, err := url.Parse(strings.TrimSpace(rawTargetURL))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return DomainObservation{}, fmt.Errorf("target must be an absolute HTTPS URL without user information")
	}
	if port := u.Port(); port != "" && port != "443" {
		return DomainObservation{}, fmt.Errorf("non-default HTTPS ports are not supported")
	}
	domain := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !validDomain(domain) {
		return DomainObservation{}, fmt.Errorf("invalid target hostname %q", u.Hostname())
	}
	u.Scheme = "https"
	u.Host = domain
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return observeTarget(ctx, u.String(), net.DefaultResolver, net.DialTimeout, http.DefaultClient)
}

func observeDomain(ctx context.Context, domain string, resolver domainResolver, dial func(string, string, time.Duration) (net.Conn, error), client *http.Client) (DomainObservation, error) {
	return observeTargetWithDependencies(ctx, "https://"+domain+"/", resolver, dial, client)
}

func observeTarget(ctx context.Context, targetURL string, resolver domainResolver, dial func(string, string, time.Duration) (net.Conn, error), client *http.Client) (DomainObservation, error) {
	return observeTargetWithDependencies(ctx, targetURL, resolver, dial, client)
}

func observeTargetWithDependencies(ctx context.Context, targetURL string, resolver domainResolver, dial func(string, string, time.Duration) (net.Conn, error), client *http.Client) (DomainObservation, error) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return DomainObservation{}, fmt.Errorf("invalid HTTPS observation target")
	}
	domain := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	now := time.Now().UTC()
	result := DomainObservation{
		SchemaVersion: "1", Collector: "approved-domain-dns-tls-http",
		Domain:     domain,
		TargetURL:  targetURL,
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
		requestURL := targetURL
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
