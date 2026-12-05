package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type resetInput struct {
	Current string `json:"current_password"`
	New     string `json:"new_password"`
}

func resetPassword(ctx context.Context, v values, r io.Reader) (any, error) {
	emailAddress, err := email(v)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(emailAddress, ".test") && !strings.HasSuffix(emailAddress, ".invalid") {
		return nil, errors.New("mailbox reset requires a reserved test email")
	}
	var p resetInput
	if err = input(v, r, &p); err != nil {
		return nil, err
	}
	if p.Current == p.New || p.Current == "" || len(p.New) < 8 || len(p.New) > 72 {
		return nil, errors.New("supply a distinct new password of 8 to 72 bytes")
	}
	if _, err = LoadTarget(); err != nil {
		return nil, err
	}
	if _, err = loadBoundTarget("DEVCLI_AUTH_TARGET_FILE", "DEVCLI_AUTH_URL"); err != nil {
		return nil, err
	}
	box, err := openMailbox()
	if err != nil {
		return nil, err
	}

	credentials := func(password string) map[string]string {
		return map[string]string{"email": emailAddress, "password": password}
	}
	current, err := signInSession(ctx, credentials(p.Current))
	if err != nil {
		return nil, fmt.Errorf("current credential did not establish a session: %w", err)
	}
	oldRevoked := false
	defer func() {
		// On a partial failure, retire the probe session that this command opened.
		if !oldRevoked {
			_, _ = post(ctx, "/revoke", map[string]string{"refresh_token": current.Refresh})
		}
	}()
	id, err := authIdentity(WithAccessToken(ctx, current.Access))
	if err != nil {
		return nil, err
	}
	previous, err := box.matches(ctx, emailAddress, "reset")
	if err != nil {
		return nil, err
	}
	started := time.Now().UTC()
	if _, err = post(ctx, "/code/reset/start", map[string]string{"email": emailAddress}); err != nil {
		return nil, fmt.Errorf("reset challenge is unconfirmed: %w", err)
	}
	code, err := box.awaitCode(ctx, emailAddress, "reset", previous, started)
	if err != nil {
		return nil, err
	}
	verified, err := post(ctx, "/code/reset/verify", map[string]string{"email": emailAddress, "code": code})
	if err != nil {
		return nil, err
	}
	var proof struct {
		Grant string `json:"grant"`
	}
	if json.Unmarshal(verified, &proof) != nil || proof.Grant == "" {
		return nil, errors.New("owner did not confirm reset proof")
	}
	if _, err = post(ctx, "/code/reset/complete", map[string]string{"email": emailAddress, "grant": proof.Grant, "password": p.New}); err != nil {
		return nil, fmt.Errorf("reset completion is unconfirmed; inspect with the new credential before retry: %w", err)
	}
	if err = expectInvalidCredential(ctx, "/refresh", map[string]string{"refresh_token": current.Refresh}); err != nil {
		return nil, err
	}
	oldRevoked = true
	if err = expectInvalidCredential(ctx, "/signin", credentials(p.Current)); err != nil {
		return nil, err
	}
	replacement, err := signInSession(ctx, credentials(p.New))
	if err != nil {
		return nil, fmt.Errorf("reset accepted; new sign-in unconfirmed: %w", err)
	}
	newID, identityErr := authIdentity(WithAccessToken(ctx, replacement.Access))
	if _, err = post(ctx, "/revoke", map[string]string{"refresh_token": replacement.Refresh}); err != nil {
		return nil, errors.New("could not confirm cleanup of the replacement probe session")
	}
	if identityErr != nil {
		return nil, identityErr
	}
	if newID != id {
		return nil, errors.New("principal changed during password reset")
	}
	return map[string]any{"user_id": id, "status": "reset", "old_refresh_revoked": true, "old_password_rejected": true, "replacement_login_confirmed": true}, nil
}

func signInSession(ctx context.Context, credentials map[string]string) (session, error) {
	raw, err := post(ctx, "/signin", credentials)
	if err != nil {
		return session{}, err
	}
	return readSession(raw)
}

func expectInvalidCredential(ctx context.Context, route string, credentials map[string]string) error {
	raw, err := post(ctx, route, credentials)
	var rejection *HTTPError
	if errors.As(err, &rejection) && rejection.Status == http.StatusUnauthorized {
		return nil
	}
	if err != nil {
		return fmt.Errorf("credential rejection could not be confirmed: %w", err)
	}
	if unexpected, parseErr := readSession(raw); parseErr == nil {
		_, _ = post(ctx, "/revoke", map[string]string{"refresh_token": unexpected.Refresh})
	}
	return errors.New("Auth accepted a credential that should have been revoked")
}
