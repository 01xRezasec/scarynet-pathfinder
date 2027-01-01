package passive

import (
	"context"
	"errors"
	"net"
	"net/http"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestObserveDomainRejectsURLAndInvalidHost(t *testing.T) {
	for _, value := range []string{"https://example.com", "*.example.com", "example.com/path", "not a domain"} {
		if _, err := ObserveDomain(context.Background(), value); err == nil {
			t.Errorf("expected %q to be rejected", value)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type observationResolver struct{}

func (observationResolver) LookupCNAME(context.Context, string) (string, error) {
	return "alias.example.net.", nil
}

func (observationResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("192.0.2.8")}}, nil
}

func TestObserveDomainRecordsDNSAndHTTPWithoutFollowingRedirects(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodHead || r.URL.Host != "example.com" || r.URL.Path != "/" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		headers := make(http.Header)
		headers.Set("Strict-Transport-Security", "max-age=31536000")
		headers.Set("Location", "https://outside.example.net/")
		return &http.Response{StatusCode: http.StatusMovedPermanently, Header: headers, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	result, err := observeDomain(context.Background(), "example.com", observationResolver{},
		func(_, _ string, _ time.Duration) (net.Conn, error) { return nil, errors.New("no TLS in test") }, client)
	if err != nil {
		t.Fatal(err)
	}
	if result.DNS.CNAME != "alias.example.net" || len(result.DNS.Addresses) != 1 || result.DNS.Addresses[0] != "192.0.2.8" {
		t.Fatalf("unexpected DNS observation: %#v", result.DNS)
	}
	if result.HTTP == nil || result.HTTP.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("expected one recorded redirect response without following it: %#v", result.HTTP)
	}
	if result.HTTP.Headers["Strict-Transport-Security"] != "max-age=31536000" {
		t.Fatalf("expected HSTS header to be recorded: %#v", result.HTTP.Headers)
	}
}

func TestDomainObservationDocumentsBoundaries(t *testing.T) {
	_, err := ObserveDomain(context.Background(), "example.com")
	if err == nil {
		// A real network may succeed or fail; only input validation is deterministic.
		return
	}
	if !strings.Contains(err.Error(), "invalid domain") {
		t.Fatalf("unexpected error: %v", err)
	}
}
