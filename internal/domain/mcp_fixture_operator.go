package domain

import (
	"context"
	"time"
)

// MCPFixtureCommand is an operator-only synthetic fixture, not user consent.
type MCPFixtureCommand struct {
	ClientID    string `json:"client_id"`
	ConsentID   string `json:"consent_id"`
	StudentID   string `json:"student_id"`
	Email       string `json:"email"`
	Resource    string `json:"resource"`
	RedirectURI string `json:"redirect_uri"`
}

type MCPFixtureReceipt struct {
	ClientID  string    `json:"client_id"`
	ConsentID string    `json:"consent_id"`
	StudentID string    `json:"student_id"`
	Resource  string    `json:"resource"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
}

type MCPFixtureStore interface {
	ApplyMCPFixture(context.Context, string, MCPFixtureCommand, bool) (MCPFixtureReceipt, error)
}
