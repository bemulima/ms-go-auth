package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSeedRecoversLostStartResponseFromMatchingMailWithoutResending(t *testing.T) {
	for _, tc := range []struct {
		name, baselineID string
	}{
		{"empty mailbox", ""},
		{"previous message for same recipient", "previous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const email = "recovery@example.test"
			const principal = "bd40c3ad-078a-4c30-b07d-f991ec92fc42"
			type mailEntry struct {
				ID, Subject string
				Created     time.Time
				To          []map[string]string
			}
			entry := func(id string) mailEntry {
				return mailEntry{id, "Authentication registration code", time.Now().UTC(), []map[string]string{{"Address": email}}}
			}
			var starts, searches, details, verifications atomic.Int32
			var delivered atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reply := func(v any) {
					t.Helper()
					if err := json.NewEncoder(w).Encode(v); err != nil {
						t.Error(err)
					}
				}
				switch r.URL.Path {
				case "/api/v1/search":
					count := searches.Add(1)
					// Interrupt the second poll of the first retry, after it saw
					// an empty mailbox or only the message in its saved baseline.
					if count == 3 {
						http.Error(w, "temporary mailbox outage", http.StatusServiceUnavailable)
						return
					}
					var messages []mailEntry
					if tc.baselineID != "" {
						messages = append(messages, entry(tc.baselineID))
					}
					if delivered.Load() {
						messages = append(messages, entry("delivered"))
					}
					reply(map[string]any{"messages": messages})
				case "/api/v1/auth/code/registration/start":
					starts.Add(1)
					// The server accepted the challenge, then lost the connection
					// before returning an HTTP response to the client.
					panic(http.ErrAbortHandler)
				case "/api/v1/message/delivered":
					details.Add(1)
					reply(map[string]any{"Subject": "Authentication registration code", "To": entry("delivered").To, "Text": "Your verification code: 061728."})
				case "/api/v1/auth/code/registration/verify":
					var body struct{ Email, Code string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email != email || body.Code != "061728" {
						t.Error("wrong email or challenge")
					}
					verifications.Add(1)
					reply(map[string]string{"grant": "fixture-grant"})
				case "/api/v1/auth/code/registration/complete":
					reply(map[string]string{"access_token": "fixture-access", "refresh_token": "fixture-refresh"})
				case "/api/auth/v1/auth/me":
					reply(map[string]any{"data": map[string]string{"user_id": principal}})
				case "/api/user/v1/users/me":
					reply(map[string]any{"data": map[string]string{"id": principal, "status": "NEW_USER"}})
				case "/api/rbac/v1/principal-role/get":
					reply(map[string]string{"role": "student"})
				case "/api/v1/auth/revoke":
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			dir, err := os.MkdirTemp(t.TempDir(), "state-")
			if err != nil {
				t.Fatal(err)
			}
			binding := filepath.Join(dir, "target")
			data, err := json.Marshal(TargetBinding{GatewayURL: server.URL, Mode: "disposable", Namespace: "recovery"})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(binding, data, 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DEVCLI_STATE_DIR", dir)
			t.Setenv("DEVCLI_MODE", "disposable")
			t.Setenv("DEVCLI_NAMESPACE", "recovery")
			t.Setenv("DEVCLI_TARGET_FILE", binding)
			t.Setenv("DEVCLI_AUTH_TARGET_FILE", binding)
			t.Setenv("DEVCLI_GATEWAY_URL", server.URL)
			t.Setenv("DEVCLI_AUTH_URL", server.URL)
			t.Setenv("DEVCLI_MAILPIT_URL", server.URL)
			run := func() (any, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				return seed(ctx, values{"email": email, "role": "student", "status": "NEW_USER", "key": "retry"}, strings.NewReader(`{"password":"fixture-password"}`))
			}
			if _, err = run(); err == nil || starts.Load() != 1 {
				t.Fatal("expected an unconfirmed start after one request")
			}
			if _, err = run(); err == nil || searches.Load() != 3 || starts.Load() != 1 || details.Load() != 0 || verifications.Load() != 0 {
				t.Fatal("a retry without a fresh message must only poll the mailbox")
			}
			delivered.Store(true)
			result, err := run()
			if err != nil {
				t.Fatal(err)
			}
			receipt, ok := result.(map[string]any)
			if !ok || receipt["user_id"] != principal || receipt["status"] != "NEW_USER" || starts.Load() != 1 || details.Load() != 1 || verifications.Load() != 1 {
				t.Fatal("expected the recovered identity and one verified challenge")
			}
		})
	}
}
