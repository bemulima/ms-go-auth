package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

const consentGateway = "https://127.0.0.1:8443"

func TestMCPConsentRevocationUsesAuthenticatedOwner(t *testing.T) {
	p := mcpConsentRevocation{ClientID: "test-client", Resource: consentGateway + "/mcp"}
	calls := 0
	got, err := submitMCPConsentRevocation(context.Background(), "disposable", consentGateway, p, func(_ context.Context, method, path string, body json.RawMessage, authenticated bool, status int, keys ...string) (json.RawMessage, error) {
		calls++
		if method != http.MethodPost || path != "/api/auth/v1/auth/mcp/consent/revoke" || !authenticated || status != http.StatusNoContent || len(keys) != 0 {
			t.Fatal("wrong owner request contract")
		}
		var decoded map[string]string
		if err := json.Unmarshal(body, &decoded); err != nil || !reflect.DeepEqual(decoded, map[string]string{"client_id": p.ClientID, "resource": p.Resource}) {
			t.Fatal("wrong revocation payload")
		}
		return json.RawMessage("null"), nil
	})
	if err != nil || calls != 1 || !reflect.DeepEqual(got, map[string]string{"status": "revoked"}) {
		t.Fatalf("unexpected result: %v, %v, calls=%d", got, err, calls)
	}
}

func TestMCPConsentRevocationRejectsUnboundInput(t *testing.T) {
	for _, tc := range []struct{ name, mode, gateway, client, resource string }{
		{"persistent", "persistent", consentGateway, "client", consentGateway + "/mcp"},
		{"plaintext", "disposable", "http://127.0.0.1:8443", "client", "http://127.0.0.1:8443/mcp"},
		{"wrong audience", "disposable", consentGateway, "client", "https://other.invalid/mcp"},
		{"query", "disposable", consentGateway, "client", consentGateway + "/mcp?other=1"},
		{"blank client", "disposable", consentGateway, "", consentGateway + "/mcp"},
		{"whitespace", "disposable", consentGateway, " client", consentGateway + "/mcp"},
		{"oversized", "disposable", consentGateway, strings.Repeat("a", 1025), consentGateway + "/mcp"},
		{"oversized encoded", "disposable", consentGateway, strings.Repeat("<", 400), consentGateway + "/mcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := submitMCPConsentRevocation(context.Background(), tc.mode, tc.gateway, mcpConsentRevocation{tc.client, tc.resource}, func(context.Context, string, string, json.RawMessage, bool, int, ...string) (json.RawMessage, error) {
				t.Fatal("invalid input reached owner")
				return nil, nil
			})
			if err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestMCPConsentRevocationPropagatesOwnerFailure(t *testing.T) {
	failure := errors.New("owner denied")
	got, err := submitMCPConsentRevocation(context.Background(), "disposable", consentGateway, mcpConsentRevocation{"test-client", consentGateway + "/mcp"}, func(context.Context, string, string, json.RawMessage, bool, int, ...string) (json.RawMessage, error) {
		return nil, failure
	})
	if got != nil || !errors.Is(err, failure) {
		t.Fatalf("failure replaced with receipt: %v %v", got, err)
	}
}
