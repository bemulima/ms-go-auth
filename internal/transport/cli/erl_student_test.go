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
	raw, _ := json.Marshal(p)
	owner := &studentOwner{checks: &checks}
	operation, err := prepareStudent(ctx, raw, studentPin, strings.Repeat("a", 64), root, owner, func(n *seedNetwork) {
		base := n.box.client.Transport.(studentTransport).base.(*http.Transport)
		if base.Proxy != nil || !base.DisableKeepAlives {
			t.Fatal("unexpected proxy or reuse")
		}
		base.DialContext = func(c context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(c, network, server.Listener.Addr().String())
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	run := func() (StudentResult, error) {
		return operation(ctx, strings.NewReader(`{"password":"fixture-password"}`))
	}
	result, err := run()
	if failRevoke {
		if err == nil || result != (StudentResult{}) {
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
		if result != (StudentResult{UserID: id, Role: "student", Status: "NEW_USER", RefreshRevoked: true}) {
			t.Fatal("wrong result")
		}
	}
	if _, err = run(); !errors.Is(err, errStudent) {
		t.Fatal("replayed seed")
	}
	if int(requests.Load()) != len(expected) || checks.Load() < requests.Load()+2 || owner.calls.Load() != 1 {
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

type studentOwner struct {
	checks *atomic.Int32
	calls  atomic.Int32
}

func (o *studentOwner) Check(_ context.Context, binding, plan string) error {
	o.checks.Add(1)
	if binding != studentPin || plan != strings.Repeat("a", 64) {
		return errStudent
	}
	return nil
}
func (o *studentOwner) Consume(_ context.Context, binding, plan string) error {
	if o.calls.Add(1) != 1 {
		return errStudent
	}
	return nil
}
func TestStudentEntryDenied(t *testing.T) {
	raw, _ := json.Marshal(studentFixture())
	owner := &studentOwner{checks: &atomic.Int32{}}
	ctx := context.Background()
	pin := strings.Repeat("a", 64)
	if _, err := PrepareStudent(ctx, append(raw, ' '), studentPin, pin, "", owner); err == nil {
		t.Fatal("changed input")
	}
	if _, err := PrepareStudent(ctx, raw, studentPin, pin, "", nil); err == nil {
		t.Fatal("missing owner")
	}
	if _, err := PrepareStudent(ctx, raw, studentPin, strings.Repeat("b", 64), "", owner); err == nil {
		t.Fatal("wrong decision")
	}
	op, err := PrepareStudent(ctx, raw, studentPin, pin, "", owner)
	if err != nil {
		t.Fatal(err)
	}
	owner.calls.Store(1)
	if _, err = op(ctx, strings.NewReader("{}")); err == nil || owner.calls.Load() != 2 {
		t.Fatal("consumed decision")
	}
}

type cancellingStudentOwner struct {
	*studentOwner
	cancel context.CancelFunc
}

func (o *cancellingStudentOwner) Consume(c context.Context, binding, plan string) error {
	o.cancel()
	return o.studentOwner.Consume(c, binding, plan)
}

func TestStudentCancelledDuringConsume(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, _ := json.Marshal(studentFixture())
	owner := &cancellingStudentOwner{&studentOwner{checks: &atomic.Int32{}}, cancel}
	root, err := os.MkdirTemp(t.TempDir(), "state-")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	op, err := prepareStudent(ctx, raw, studentPin, strings.Repeat("a", 64), root, owner, func(n *seedNetwork) {
		n.box.client.Transport.(studentTransport).base.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
			requests.Add(1)
			return nil, errStudent
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = op(context.Background(), strings.NewReader(`{"password":"fixture-password"}`))
	if err == nil || owner.calls.Load() != 1 || requests.Load() != 0 {
		t.Fatal("cancelled owner reached transport")
	}
}

func TestStudentConcurrentCopiesShareOneAttempt(t *testing.T) {
	ctx := context.Background()
	raw, _ := json.Marshal(studentFixture())
	owner := &studentOwner{checks: &atomic.Int32{}}
	// Simulate a decision already consumed in another process. No HTTP is allowed.
	owner.calls.Store(1)
	op, err := PrepareStudent(ctx, raw, studentPin, strings.Repeat("a", 64), "", owner)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	done := make(chan error, 16)
	for i := 0; i < cap(done); i++ {
		go func(copyOp StudentOperation) {
			<-start
			_, err := copyOp(ctx, strings.NewReader("{}"))
			done <- err
		}(op)
	}
	close(start)
	for i := 0; i < cap(done); i++ {
		if !errors.Is(<-done, errStudent) {
			t.Fatal("unexpected success")
		}
	}
	if owner.calls.Load() != 2 {
		t.Fatal("multiple claims for one approval")
	}
}
