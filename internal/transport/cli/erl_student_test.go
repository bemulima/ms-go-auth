//go:build erl_student_test

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Same synthetic snapshot and canonical digest as test_epic_student.py.
const studentPin = "4f32fa8206c89a9a986b1e694c491ae60f21d86d41c9c3784feaddcf55722359"

func studentFixture() studentPlan {
	return studentPlan{Auth: "10.1.60.2", Gateway: "10.1.60.3", Mailpit: "10.1.60.5", Expires: 2000000000,
		Grant:   "1cc30f63b20bef2bf0686d2c692186a5a7ba4f2c6ccd2c2dab2cbe51b4b9c793",
		Network: strings.Repeat("6", 64), Schema: "erl-student.v1", Project: "erl-erl-accept-86", Role: "student", Status: "NEW_USER",
		Namespace: "student-49587f38b08e2414805c7552", Email: "student-49587f38b08e2414805c7552@example.test", Key: "student-v1"}
}

func TestStudentRegistration(t *testing.T) {
	t.Run("success", func(t *testing.T) { checkRegistration(t, false) })
	t.Run("revocation unconfirmed", func(t *testing.T) { checkRegistration(t, true) })
}
func checkRegistration(t *testing.T, failRevoke bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := studentFixture()
	const id = "12345678-1234-4234-8234-123456789abc"
	var requests, checks atomic.Int32
	expected := []string{"/api/v1/search", "/api/v1/auth/code/registration/start", "/api/v1/search", "/api/v1/message/fixture", "/api/v1/auth/code/registration/verify", "/api/v1/auth/code/registration/complete", "/api/auth/v1/auth/me", "/api/user/v1/users/me", "/api/rbac/v1/principal-role/get", "/api/v1/auth/revoke"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(requests.Add(1)) - 1
		if i >= len(expected) || r.URL.Path != expected[i] {
			t.Error("unexpected request")
			http.Error(w, "", 400)
			return
		}
		reply := func(v any) {
			if json.NewEncoder(w).Encode(v) != nil {
				t.Error("response")
			}
		}
		msg := map[string]any{"ID": "fixture", "Subject": "Authentication registration code", "Created": time.Now().UTC(), "To": []map[string]string{{"Address": p.Email}}}
		if i >= 6 && i <= 8 && r.Header.Get("Authorization") != "Bearer fixture-access" {
			t.Error("wrong credential")
		}
		switch i {
		case 0:
			reply(map[string]any{"messages": []any{}})
		case 1:
			w.WriteHeader(204)
		case 2:
			reply(map[string]any{"messages": []any{msg}})
		case 3:
			msg["Text"] = "Your verification code: 061728."
			reply(msg)
		case 4:
			var body struct{ Email, Code string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Email != p.Email || body.Code != "061728" {
				t.Error("wrong code")
			}
			reply(map[string]string{"grant": "fixture-grant"})
		case 5:
			reply(map[string]string{"access_token": "fixture-access", "refresh_token": "fixture-refresh"})
		case 6:
			reply(map[string]any{"data": map[string]string{"user_id": id}})
		case 7:
			reply(map[string]any{"data": map[string]string{"id": id, "status": "NEW_USER"}})
		case 8:
			if r.URL.Query().Get("user_id") != id {
				t.Error("wrong UUID")
			}
			reply(map[string]string{"role": "student"})
		case 9:
			if failRevoke {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	root, err := os.MkdirTemp(t.TempDir(), "state-")
	if err != nil {
		t.Fatal(err)
	}
	n, err := p.network(ctx, studentPin, root, func(_ context.Context, b studentPlan) error {
		checks.Add(1)
		if b != p {
			return errStudent
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	base := n.box.client.Transport.(studentTransport).base.(*http.Transport)
	if base.Proxy != nil || !base.DisableKeepAlives {
		t.Fatal("unexpected proxy or reuse")
	}
	base.DialContext = func(c context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, network, server.Listener.Addr().String())
	}
	run := func() (any, error) {
		return p.seedStudent(ctx, n, strings.NewReader(`{"password":"fixture-password"}`))
	}
	result, err := run()
	if failRevoke {
		if err == nil || result != nil {
			t.Fatal("unconfirmed revocation accepted")
		}
		paths, _ := filepath.Glob(filepath.Join(root, "*.json"))
		if len(paths) != 1 {
			t.Fatal("missing checkpoint")
		}
		raw, readErr := os.ReadFile(paths[0])
		var saved seedState
		if readErr != nil || json.Unmarshal(raw, &saved) != nil || saved.Stage != "revoking" {
			t.Fatal("incorrect checkpoint")
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		data := result.(map[string]any)
		if data["user_id"] != id || data["status"] != "NEW_USER" || data["role"] != "student" || data["reused"] != false || len(data) != 5 {
			t.Fatal("wrong result")
		}
	}
	if _, err = run(); !errors.Is(err, errSeedConflict) {
		t.Fatal("replayed seed")
	}
	if int(requests.Load()) != len(expected) || checks.Load() != requests.Load()+1 {
		t.Fatal("request or guard count")
	}
}

func TestStudentDenied(t *testing.T) {
	p := studentFixture()
	ctx := context.Background()
	if _, err := p.network(ctx, studentPin, "", nil); err == nil {
		t.Fatal("missing guard")
	}
	if p.valid(strings.Repeat("0", 64)) {
		t.Fatal("wrong digest")
	}
	for _, edit := range []func(*studentPlan){
		func(b *studentPlan) { b.Status = "ACTIVE" }, func(b *studentPlan) { b.Role = "admin" },
		func(b *studentPlan) { b.Expires = 1 }, func(b *studentPlan) { b.Mailpit = b.Auth },
		func(b *studentPlan) { b.Gateway = "10.1.61.3" }, func(b *studentPlan) { b.Auth = "8.8.8.8" },
		func(b *studentPlan) { b.Auth = "localhost" }, func(b *studentPlan) { b.Email = "other@example.test" },
	} {
		b := p
		edit(&b)
		raw, _ := json.Marshal(b)
		if b.valid(studentHash(raw)) {
			t.Fatal("accepted invalid binding")
		}
	}
	for _, url := range []string{"http://10.1.60.3:9090/api/user/admin/v1/users", "http://10.1.60.2:8081/api/v1/auth/signin", "http://10.1.60.5:8025/api/v1/search?query=all", "http://10.1.60.5:8025/api/v1/message/../foo", "http://10.1.60.5:8025/api/v1/message/fixture?other=1"} {
		r, err := http.NewRequest("GET", url, nil)
		if err != nil || p.allows(r) {
			t.Fatal("unexpected route")
		}
	}
	n, err := p.network(ctx, studentPin, "", func(context.Context, studentPlan) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if n.box.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("redirect allowed")
	}
	s := n.box.client.Transport.(studentTransport)
	s.base = nil
	s.guard = func(context.Context, studentPlan) error { return errStudent }
	r, _ := http.NewRequest("GET", n.box.origin+"/api/v1/message/fixture", nil)
	if _, err = s.RoundTrip(r); !errors.Is(err, errStudent) {
		t.Fatal("revoked binding")
	}
}
