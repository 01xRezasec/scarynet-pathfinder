package passive

import (
	"context"
	"errors"
	"io"
	"net"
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

func TestObserveTargetRequestsExactURLPath(t *testing.T) {
	const target = "https://example.com/instance-123/login?next=%2Fhome"
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %q, want HEAD", r.Method)
		}
		if got := r.URL.RequestURI(); got != "/instance-123/login?next=%2Fhome" {
			t.Errorf("request URI = %q, want exact instance path and query", got)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	result, err := observeTargetWithDependencies(context.Background(), target, observationResolver{},
		func(_, _ string, _ time.Duration) (net.Conn, error) { return nil, errors.New("test TLS unavailable") }, client)
	if err != nil {
		t.Fatal(err)
	}
	if result.TargetURL != target {
		t.Fatalf("target URL = %q, want %q", result.TargetURL, target)
	}
	if result.Domain != "example.com" {
		t.Fatalf("domain = %q, want example.com", result.Domain)
	}
	if result.HTTP == nil || result.HTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP observation: %#v", result.HTTP)
	}
}
