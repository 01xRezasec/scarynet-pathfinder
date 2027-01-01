package passive

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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

type observationResolver struct{}

func (observationResolver) LookupCNAME(context.Context, string) (string, error) {
	return "alias.example.net.", nil
}

func (observationResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("192.0.2.8")}}, nil
}

func TestObserveDomainRecordsDNSAndHTTPWithoutFollowingRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Location", "https://outside.example.net/")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer server.Close()

	client := server.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errors.New("test redirect policy should not be reached")
	}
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
