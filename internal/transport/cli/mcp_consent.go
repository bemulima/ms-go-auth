package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type mcpConsentRevocation struct {
	ClientID string `json:"client_id"`
	Resource string `json:"resource"`
}

type mcpConsentRequest func(context.Context, string, string, json.RawMessage, bool, int, ...string) (json.RawMessage, error)

// The caller must use LoadTarget before invoking this operation. This is a
// Student-owned revocation, never a fixture grant or administrative mutation.
func submitMCPConsentRevocation(ctx context.Context, mode, gateway string, p mcpConsentRevocation, request mcpConsentRequest) (map[string]string, error) {
	if mode != "disposable" || !strings.HasPrefix(gateway, "https://") || p.Resource != gateway+"/mcp" {
		return nil, errors.New("MCP consent revocation requires the authorized disposable HTTPS resource")
	}
	if p.ClientID == "" || len(p.ClientID) > 1024 || strings.TrimSpace(p.ClientID) != p.ClientID || strings.ContainsAny(p.ClientID, "\r\n\x00") {
		return nil, errors.New("invalid MCP client identifier")
	}
	body, err := json.Marshal(p)
	if err != nil || len(body) > 2048 {
		return nil, errors.New("invalid MCP consent input")
	}
	if _, err = request(ctx, http.MethodPost, "/api/auth/v1/auth/mcp/consent/revoke", body, true, http.StatusNoContent); err != nil {
		return nil, err
	}
	return map[string]string{"status": "revoked"}, nil
}
