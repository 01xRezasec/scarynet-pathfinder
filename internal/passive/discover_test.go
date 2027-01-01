package passive

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeResolver struct{}

func (fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if host == "api.example.com" {
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}, nil
	}
	return nil, nil
}

func TestDiscoverRestrictsCTNamesToApprovedDomain(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("output") != "json" || r.URL.Query().Get("q") != "%.example.com" {
			t.Fatalf("unexpected CT query: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`[{"name_value":"example.com\napi.example.com\nnot-example.com\n*.dev.example.com"}]`))
	}))
	defer server.Close()
	result, err := discover(context.Background(), []string{"example.com"}, server.Client(), server.URL, fakeResolver{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ApprovedDomains) != 1 || result.ApprovedDomains[0] != "example.com" {
		t.Fatalf("approved scope was not preserved: %#v", result.ApprovedDomains)
	}
	if len(result.Assets) != 3 {
		t.Fatalf("expected root and two in-scope names, got %d: %#v", len(result.Assets), result.Assets)
	}
	for _, asset := range result.Assets {
		if asset.Hostname != "example.com" && asset.Hostname != "api.example.com" && asset.Hostname != "dev.example.com" {
			t.Fatalf("out-of-scope hostname returned: %s", asset.Hostname)
		}
	}
	foundAPI := false
	for _, asset := range result.Assets {
		if asset.Hostname == "api.example.com" {
			foundAPI = true
			if len(asset.Addresses) != 1 || asset.Addresses[0] != "192.0.2.10" {
				t.Fatalf("unexpected API addresses: %#v", asset.Addresses)
			}
		}
	}
	if !foundAPI {
		t.Fatal("expected API asset")
	}
}

func TestDiscoverRejectsInvalidDomain(t *testing.T) {
	_, err := discover(context.Background(), []string{"https://example.com"}, http.DefaultClient, "https://ct.invalid/", fakeResolver{})
	if err == nil {
		t.Fatal("expected invalid domain error")
	}
}

func TestDiscoverRequiresApprovedDomain(t *testing.T) {
	_, err := discover(context.Background(), nil, http.DefaultClient, "https://ct.invalid/", fakeResolver{})
	if err == nil {
		t.Fatal("expected empty scope error")
	}
}

func TestDiscoverDoesNotAssumeApexWasObserved(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name_value":"api.example.com"}]`))
	}))
	defer server.Close()
	result, err := discover(context.Background(), []string{"example.com"}, server.Client(), server.URL, fakeResolver{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].Hostname != "api.example.com" {
		t.Fatalf("collector must report only names actually returned by CT, got %#v", result.Assets)
	}
}

func TestDiscoverReportsEmptyCTResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	result, err := discover(context.Background(), []string{"example.com"}, server.Client(), server.URL, fakeResolver{})
	if err == nil {
		t.Fatal("expected an incomplete-discovery error when CT returns no matching names")
	}
	if len(result.Assets) != 0 {
		t.Fatalf("expected no invented assets, got %#v", result.Assets)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "no matching in-scope certificate names") {
		t.Fatalf("expected an explicit empty-result warning, got %#v", result.Warnings)
	}
}
