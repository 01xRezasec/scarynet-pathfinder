package passive

import (
	"context"
	"strings"
	"testing"
)

func TestObserveDomainRejectsURLAndInvalidHost(t *testing.T) {
	for _, value := range []string{"https://example.com", "*.example.com", "example.com/path", "not a domain"} {
		if _, err := ObserveDomain(context.Background(), value); err == nil {
			t.Errorf("expected %q to be rejected", value)
		}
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
