package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"os"
	"regexp"
	"strings"
)

const authBase = "/api/auth/v1/auth"

var codePattern = regexp.MustCompile("^[0-9]{6}$")

func operations() []operation {
	return []operation{
		{"user seed", "Provision or recover a minimal active student using real email registration, User and RBAC", "email role status key", "input session-out", seed},
		{"auth start-registration", "Send a registration code through SMTP", "email", "", challenge("registration", "start")},
		{"auth verify-registration", "Read {code} privately and save the single-use grant", "email grant-out", "input", challenge("registration", "verify")},
		{"auth complete-registration", "Read {grant,password}, complete registration and save session to a new private file", "email session-out", "input", challenge("registration", "complete")},
		{"auth reset-password", "Reset a controlled test account through SMTP and confirm session revocation", "email", "input", resetPassword},
		{"auth request-password-reset", "Request a reset code through SMTP", "email", "", challenge("reset", "start")},
		{"auth verify-password-reset", "Read {code} privately and save the reset grant", "email grant-out", "input", challenge("reset", "verify")},
		{"auth complete-password-reset", "Read {grant,password} privately and complete password reset", "email", "input", challenge("reset", "complete")},
		{"auth login", "Sign in with {password} and save a new private session file", "email session-out", "input", login},
		{"auth refresh", "Read {refresh_token} and save rotated credentials in a new private file", "session-out", "input", refresh},
		{"auth logout", "Read {refresh_token} and revoke the session", "", "input", logout},
		{"auth revoke-mcp-consent", "Revoke the authenticated student MCP consent for the disposable HTTPS resource", "input", "", revokeMCPConsent},
		{"auth prepare-mcp-fixture", "Prepare a disposable public MCP client and consent", "input", "", mcpFixture(false)},
		{"auth disable-mcp-fixture", "Disable the exact disposable public MCP client and consent", "input", "", mcpFixture(true)},
	}
}

func email(v values) (string, error) {
	s := strings.ToLower(strings.TrimSpace(v["email"]))
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 {
		return "", errors.New("invalid email")
	}
	return s, nil
}

func post(ctx context.Context, path string, payload any) (json.RawMessage, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("invalid request")
	}
	if strings.HasPrefix(path, "/code/") || path == "/revoke" {
		ctx = context.WithValue(ctx, ownerTargetKey{}, "auth")
		return OwnerRequest(ctx, "POST", "/api/v1/auth"+path, body, false)
	}
	return OwnerRequest(ctx, "POST", authBase+path, body, false)
}

func privateOutput(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("private output must be a new file in an existing private directory")
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.New("unable to persist private output")
	}
	return nil
}

type session struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func readSession(data json.RawMessage) (session, error) {
	var s session
	if json.Unmarshal(data, &s) != nil || s.Access == "" || s.Refresh == "" {
		return s, errors.New("auth returned no session")
	}
	return s, nil
}

func challenge(purpose, action string) handler {
	return func(ctx context.Context, v values, in io.Reader) (any, error) {
		e, err := email(v)
		if err != nil {
			return nil, err
		}
		payload := map[string]string{"email": e}
		switch action {
		case "verify":
			var p struct {
				Code string `json:"code"`
			}
			if err = input(v, in, &p); err != nil {
				return nil, err
			}
			if !codePattern.MatchString(p.Code) {
				return nil, errors.New("invalid code")
			}
			payload["code"] = p.Code
		case "complete":
			var p struct {
				Grant    string `json:"grant"`
				Password string `json:"password"`
			}
			if err = input(v, in, &p); err != nil {
				return nil, err
			}
			if p.Grant == "" || p.Password == "" {
				return nil, errors.New("grant and password required")
			}
			payload["grant"] = p.Grant
			payload["password"] = p.Password
		}
		raw, err := post(ctx, "/code/"+purpose+"/"+action, payload)
		if err != nil {
			return nil, err
		}
		switch {
		case action == "verify":
			var r struct {
				Grant string `json:"grant"`
			}
			if json.Unmarshal(raw, &r) != nil || r.Grant == "" {
				return nil, errors.New("auth returned no grant")
			}
			secret, _ := json.Marshal(r)
			if err = persistCredential(ctx, secret); err != nil {
				return nil, err
			}
		case action == "complete" && purpose == "registration":
			return saveSessionReceipt(ctx, v, raw)
		}
		return map[string]string{"purpose": purpose, "action": action, "status": "accepted"}, nil
	}
}

func credentials(v values, in io.Reader) (string, error) {
	var p struct {
		Password string `json:"password"`
	}
	if err := input(v, in, &p); err != nil {
		return "", err
	}
	if p.Password == "" {
		return "", errors.New("password required")
	}
	return p.Password, nil
}

func login(ctx context.Context, v values, in io.Reader) (any, error) {
	e, err := email(v)
	if err != nil {
		return nil, err
	}
	pass, err := credentials(v, in)
	if err != nil {
		return nil, err
	}
	data, err := post(ctx, "/signin", map[string]string{"email": e, "password": pass})
	if err != nil {
		return nil, err
	}
	return saveSessionReceipt(ctx, v, data)
}

func loadRefresh(v values, in io.Reader) (map[string]string, error) {
	var s session
	if err := input(v, in, &s); err != nil {
		return nil, err
	}
	if s.Refresh == "" {
		return nil, errors.New("refresh_token required")
	}
	return map[string]string{"refresh_token": s.Refresh}, nil
}

func refresh(ctx context.Context, v values, in io.Reader) (any, error) {
	p, err := loadRefresh(v, in)
	if err != nil {
		return nil, err
	}
	raw, err := post(ctx, "/refresh", p)
	if err != nil {
		return nil, err
	}
	return saveSessionReceipt(ctx, v, raw)
}
func logout(ctx context.Context, v values, in io.Reader) (any, error) {
	p, err := loadRefresh(v, in)
	if err != nil {
		return nil, err
	}
	_, err = post(ctx, "/revoke", p)
	if err != nil {
		return nil, err
	}
	return map[string]string{"status": "revoked"}, nil
}

func revokeMCPConsent(ctx context.Context, v values, in io.Reader) (any, error) {
	var p mcpConsentRevocation
	if err := input(v, in, &p); err != nil {
		return nil, err
	}
	target, err := LoadTarget()
	if err != nil {
		return nil, err
	}
	return submitMCPConsentRevocation(ctx, target.Mode, target.GatewayURL, p, ownerRequest)
}

func saveSessionReceipt(ctx context.Context, v values, raw json.RawMessage) (any, error) {
	s, err := readSession(raw)
	if err != nil {
		return nil, err
	}
	secret, _ := json.Marshal(s)
	if err = persistCredential(ctx, secret); err != nil {
		return nil, err
	}
	id, err := authIdentity(WithAccessToken(ctx, s.Access))
	if err != nil {
		return nil, err
	}
	return map[string]string{"user_id": id, "status": "authenticated"}, nil
}

func authIdentity(ctx context.Context) (string, error) {
	raw, err := OwnerRequest(ctx, "GET", authBase+"/me", nil, true)
	if err != nil {
		return "", err
	}
	var r struct {
		Data struct {
			ID string `json:"user_id"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &r) != nil || !uuid.MatchString(r.Data.ID) {
		return "", errors.New("missing canonical Auth identity")
	}
	return r.Data.ID, nil
}
