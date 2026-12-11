package fixture

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/example/auth-service/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

const testEmail = "student@example.test"
const testID = "11111111-1111-4111-8111-111111111111"

type lookup struct {
	account *domain.AuthUser
	err     error
	calls   int
}

func (l *lookup) ReadFixture(ctx context.Context, email string) (*domain.AuthUser, error) {
	l.calls++
	if email != testEmail || ctx.Err() != nil {
		return nil, errors.New("unexpected read")
	}
	return l.account, l.err
}

func sample() Grant {
	return Grant{Schema: "fixture.test.v1", Scope: Scope{
		Namespace: "erl-fixture", RunID: strings.Repeat("1", 32), AuthRevision: strings.Repeat("a", 40), UserRevision: strings.Repeat("b", 40),
		DataSHA256: strings.Repeat("c", 64), FixtureSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("student\x00"+testEmail))),
		Action: "seed", Status: "ACTIVE",
	}, IssuedAt: 1700000000, ExpiresAt: 1700000300}
}

func TestGrantVector(t *testing.T) {
	b, err := json.Marshal(sample())
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != "6a8811629e38834893855cafb06a7b671c5f1562b991addf1211dadd7ed171e1" {
		t.Fatal("fixture.test.v1 encoding drift")
	}
}

type harness struct {
	grant     Grant
	obs       Observation
	now       int64
	reader    *lookup
	password  []byte
	key       ed25519.PrivateKey
	inspector *Inspector
	checks    int
	after     func()
}

func fresh(t *testing.T) *harness {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{grant: sample(), key: key, reader: &lookup{err: domain.ErrNotFound}, now: 1700000010, password: []byte("synthetic-test-only")}
	h.obs = Observation{Scope: h.grant.Scope, Tier: "TEST", Role: "student", DataReady: true, Isolated: true}
	h.inspector, err = NewInspector(pub, func(context.Context) (Observation, error) {
		h.checks++
		if h.checks == 2 && h.after != nil {
			h.after()
		}
		return h.obs, nil
	}, h.reader)
	if err != nil {
		t.Fatal(err)
	}
	clear(pub)
	h.inspector.now = func() time.Time { return time.Unix(h.now, 0) }
	return h
}

func (h *harness) sign() []byte {
	b, _ := json.Marshal(h.grant)
	return ed25519.Sign(h.key, b)
}

func (h *harness) expect(t *testing.T, signature []byte, want State) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	state, err := h.inspector.Inspect(ctx, h.grant, signature, "student", testEmail, h.password)
	if state != want || (err == nil) != (want == Absent || want == Present) {
		t.Fatalf("state %s, error %v", state, err)
	}
	if err != nil && strings.Contains(err.Error(), "secret") {
		t.Fatal("private failure escaped")
	}
}

func TestExactActions(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("synthetic-test-only"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"seed", "reuse", "activate"} {
		t.Run(action, func(t *testing.T) {
			h := fresh(t)
			h.grant.Action = action
			if action != "seed" {
				h.grant.PrincipalID = testID
			}
			h.obs.Scope = h.grant.Scope
			sig := h.sign()
			if action == "seed" {
				h.expect(t, sig, Absent)
			} else {
				h.expect(t, sig, Conflict)
			}
			v := string(hash)
			h.reader.account = &domain.AuthUser{ID: testID, Email: testEmail, EmailVerified: true, PasswordHash: &v}
			h.reader.err = nil
			if action == "seed" {
				h.expect(t, sig, Conflict)
				return
			}
			h.expect(t, sig, Present)
			h.reader.account.ID = "21111111-1111-4111-8111-111111111111"
			h.expect(t, sig, Conflict)
			h.reader.account.ID = testID
			h.password[0] = 'X'
			h.expect(t, sig, Conflict)
			h.reader.account.PasswordHash = nil
			h.expect(t, sig, Conflict)
			v = "malformed"
			h.reader.account.PasswordHash = &v
			h.expect(t, sig, Unknown)
		})
	}
}

func TestDenyBeforeRead(t *testing.T) {
	for name, change := range map[string]func(*harness){
		"namespace":      func(h *harness) { h.obs.Namespace = "erl-other" },
		"run":            func(h *harness) { h.obs.RunID = strings.Repeat("2", 32) },
		"digest":         func(h *harness) { h.obs.DataSHA256 = strings.Repeat("d", 64) },
		"revision":       func(h *harness) { h.obs.UserRevision = strings.Repeat("d", 40) },
		"auth":           func(h *harness) { h.obs.AuthRevision = strings.Repeat("d", 40) },
		"status":         func(h *harness) { h.obs.Status = "NEW_USER" },
		"production":     func(h *harness) { h.obs.Tier = "MAIN" },
		"role":           func(h *harness) { h.obs.Role = "admin" },
		"isolation":      func(h *harness) { h.obs.Isolated = false },
		"readiness":      func(h *harness) { h.obs.DataReady = false },
		"expired":        func(h *harness) { h.now = h.grant.ExpiresAt },
		"future":         func(h *harness) { h.now = h.grant.IssuedAt - 1 },
		"ttl":            func(h *harness) { h.grant.ExpiresAt++ },
		"fixture":        func(h *harness) { h.grant.FixtureSHA256 = strings.Repeat("f", 64); h.obs.Scope = h.grant.Scope },
		"activate_no_id": func(h *harness) { h.grant.Action = "activate"; h.obs.Scope = h.grant.Scope },
		"activate_bad_status": func(h *harness) {
			h.grant.Action = "activate"
			h.grant.PrincipalID = testID
			h.grant.Status = "NEW_USER"
			h.obs.Scope = h.grant.Scope
		},
		"seed_with_id":       func(h *harness) { h.grant.PrincipalID = testID; h.obs.Scope = h.grant.Scope },
		"unapproved_action":  func(h *harness) { h.grant.Action = "admin"; h.obs.Scope = h.grant.Scope },
		"oversized_password": func(h *harness) { h.password = make([]byte, 73) },
		"guard_error": func(h *harness) {
			h.inspector.guard = func(context.Context) (Observation, error) { return h.obs, errors.New("secret") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := fresh(t)
			change(h)
			h.expect(t, h.sign(), Unknown)
			if h.reader.calls != 0 {
				t.Fatal("unauthorized fixture read")
			}
		})
	}
}

func TestIndependentSignatureAndLifetime(t *testing.T) {
	h := fresh(t)
	forged := fresh(t).sign()
	h.expect(t, forged, Unknown)
	h.expect(t, nil, Unknown)
	sig := h.sign()
	h.grant.Status = "NEW_USER"
	h.obs.Status = h.grant.Status
	h.expect(t, sig, Unknown)
	for _, email := range []string{"student@example.com", "u..v@example.test", "u.@example.test", "student+TAG@example.test"} {
		h.grant.FixtureSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("student\x00"+email)))
		h.obs.Scope = h.grant.Scope
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		state, err := h.inspector.Inspect(ctx, h.grant, h.sign(), "student", email, h.password)
		cancel()
		if err == nil || state != Unknown {
			t.Fatal("accepted noncanonical or real address")
		}
	}
	if h.reader.calls != 0 {
		t.Fatal("read before signature or input verification")
	}
	for name, after := range map[string]func(*harness){
		"drift":  func(h *harness) { h.obs.DataReady = false },
		"expiry": func(h *harness) { h.now = h.grant.ExpiresAt },
	} {
		t.Run(name, func(t *testing.T) {
			h := fresh(t)
			h.after = func() { after(h) }
			h.expect(t, h.sign(), Unknown)
			if h.reader.calls != 1 || h.checks != 2 {
				t.Fatal("missing independent recheck")
			}
		})
	}
}

func TestAmbiguousStateNeverReportsAbsence(t *testing.T) {
	for _, tc := range []struct {
		account *domain.AuthUser
		err     error
		want    State
	}{
		{nil, domain.ErrFixtureConflict, Conflict},
		{nil, nil, Unknown},
		{nil, errors.New("secret"), Unknown},
		{nil, errors.Join(domain.ErrNotFound, errors.New("secret")), Unknown},
		{&domain.AuthUser{}, domain.ErrNotFound, Unknown},
	} {
		h := fresh(t)
		h.reader.account = tc.account
		h.reader.err = tc.err
		h.expect(t, h.sign(), tc.want)
	}
}

func TestContextAndConfiguration(t *testing.T) {
	h := fresh(t)
	for _, key := range []ed25519.PublicKey{make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		if _, err := NewInspector(key, h.inspector.guard, h.reader); err == nil {
			t.Fatal("invalid owner key accepted")
		}
	}
	if _, err := NewInspector(nil, h.inspector.guard, h.reader); err == nil {
		t.Fatal("missing owner key")
	}
	if _, err := NewInspector(h.inspector.public, nil, h.reader); err == nil {
		t.Fatal("missing guard")
	}
	if _, err := NewInspector(h.inspector.public, h.inspector.guard, nil); err == nil {
		t.Fatal("missing reader")
	}
	expired, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()
	for _, ctx := range []context.Context{context.Background(), expired} {
		state, err := h.inspector.Inspect(ctx, h.grant, h.sign(), "student", testEmail, h.password)
		if state != Unknown || err == nil || h.reader.calls != 0 {
			t.Fatal("missing or invalid deadline accepted")
		}
	}
}
