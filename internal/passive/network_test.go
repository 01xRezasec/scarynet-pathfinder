package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	seedpkg "github.com/01xRezasec/scarynet-pathfinder/internal/seed"
)

func TestDiscoverNetworkRequiresExplicitlyInScopeSeeds(t *testing.T) {
	_, err := DiscoverNetwork(context.Background(), []seedpkg.Item{{Kind: "ip", Normalized: "192.0.2.1", InScope: false}})
	if err == nil {
		t.Fatal("expected out-of-scope seeds to be ignored")
	}
}

func TestDiscoverASNPrefixesAreCorrelatedNotAuthorizedTargets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resource") != "AS64500" {
			t.Fatalf("unexpected ASN query: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"data":{"prefixes":[{"prefix":"198.51.100.0/24"},{"prefix":"2001:db8::/32"},{"prefix":"198.51.100.0/24"}]}}`))
	}))
	defer server.Close()

	result := NetworkResult{Assets: []NetworkAsset{}}
	client := server.Client()
	old := ripeStatEndpoint
	ripeStatEndpoint = server.URL
	defer func() { ripeStatEndpoint = old }()
	if err := discoverASNPrefixes(context.Background(), client, "AS64500", &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 2 {
		t.Fatalf("expected two deduplicated prefixes, got %d", len(result.Assets))
	}
	for _, asset := range result.Assets {
		if asset.Disposition != "correlated-third-party-review-required" {
			t.Fatalf("announced prefix must not become an approved target: %+v", asset)
		}
	}
}

func TestDiscoverNetworkUsesOnlyApprovedASN(t *testing.T) {
	result, err := DiscoverNetwork(context.Background(), []seedpkg.Item{
		{Kind: "asn", Normalized: "AS64500", InScope: false},
	})
	if err == nil || len(result.ApprovedSeeds) != 0 {
		t.Fatalf("out-of-scope ASN must not be queried: result=%+v err=%v", result, err)
	}
}
