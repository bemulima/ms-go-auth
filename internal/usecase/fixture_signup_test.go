//go:build erl_test_owner

package usecase

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"strings"
	"testing"
	"time"
)

type testSignupStore struct {
	*t16Store
	verified bool
}

func (s testSignupStore) EnsureSignupPrincipal(ctx context.Context, id string) (*domain.AuthUser, error) {
	u, e := s.t16Store.EnsureSignupPrincipal(ctx, id)
	if u != nil {
		u.EmailVerified = s.verified
	}
	return u, e
}

type forbiddenReservation struct{ t *testing.T }

func (r forbiddenReservation) ApplyFixture(context.Context, fixture.Change) error {
	r.t.Fatal("unexpected reservation")
	return errT16Failure
}
func TestFixtureSignupRequiresCredential(t *testing.T) {
	f := newT16(t)
	s := TestSignup{Reservation: forbiddenReservation{t}, Store: f.store, Proof: f.proof, Roles: f.roles, CreateProfile: func(context.Context, string, string) error { return nil }}
	if s.Seed(context.Background(), fixture.Change{}, "synthetic", []byte(`{"password":"different"}`)) == nil || f.proof.calls != 0 {
		t.Fatal("invalid seed")
	}
}
func TestFixtureSignupCompletion(t *testing.T) {
	for _, mode := range strings.Fields("ok unverified lost-proof credential profile revoked role completion") {
		t.Run(mode, func(t *testing.T) {
			f := newT16(t)
			ctx := context.Background()
			const email = "t16@example.test"
			a := fixture.Reviewed{Principal: "student-id", Operation: "signup-id", ProofFingerprint: signupProofFingerprint(email, "synthetic")}
			_, err := f.store.BeginSignupCompletion(ctx, email, a.ProofFingerprint, a.Operation, a.Principal)
			if err != nil {
				t.Fatal(err)
			}
			password := []byte("t16-private-test-password")
			switch mode {
			case "lost-proof":
				f.proof.loseResponse = true
			case "credential":
				password = []byte("wrong")
			case "role":
				f.roles.err = errT16Failure
			case "completion":
				f.store.casErr = errT16Failure
			}
			calls := 0
			s := TestSignup{Store: testSignupStore{f.store, mode != "unverified"}, Proof: f.proof, Roles: f.roles, CreateProfile: func(_ context.Context, id, principal string) error {
				calls++
				if id != "decision" || principal != a.Principal || mode == "profile" {
					return errT16Failure
				}
				return nil
			}}
			run := func() error {
				return s.finish(ctx, email, "decision", a, "synthetic", password, func() bool { return mode != "revoked" || calls == 0 })
			}
			err = run()
			op, _ := f.store.FindSignupCompletionByPrincipal(ctx, a.Principal)
			if (err == nil) != (mode == "ok") || (op.State == domain.SignupCompleted) != (mode == "ok") || calls > 1 {
				t.Fatal("unexpected completion", err)
			}
			if mode == "ok" && (run() == nil || calls != 1 || f.proof.calls != 1 || !f.roles.ids[a.Principal]) {
				t.Fatal("replayed or missing role")
			}
			if (mode == "profile" || mode == "revoked") && len(f.roles.ids) != 0 {
				t.Fatal("unexpected role assignment")
			}
		})
	}
}

type signedReservation struct {
	store *t16Store
	used  bool
}

func (d *signedReservation) ReadFixture(context.Context, string) (*domain.AuthUser, error) {
	return nil, domain.ErrNotFound
}
func (d *signedReservation) ApplyFixture(ctx context.Context, c fixture.Change) error {
	if d.used || !c.Current(ctx) {
		return errT16Failure
	}
	d.used = true
	a := c.Allocation()
	_, e := d.store.BeginSignupCompletion(ctx, c.Email(), a.ProofFingerprint, a.Operation, a.Principal)
	return e
}

func signedSignupCase(t *testing.T, ctx context.Context, fingerprint string) (TestSignup, fixture.Change, []byte, *signedReservation, *t16Fixture, *int) {
	t.Helper()
	const changeID = "11111111-1111-4111-8111-111111111111"
	f := newT16(t)
	d := &signedReservation{store: f.store}
	pub, grant, _ := ed25519.GenerateKey(nil)
	owner, priv, _ := ed25519.GenerateKey(nil)
	peer, other, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	g := fixture.Grant{Schema: "fixture.test.v1", IssuedAt: now, ExpiresAt: now + 60, Scope: fixture.Scope{Namespace: "erl-fixture", RunID: strings.Repeat("1", 32), AuthRevision: strings.Repeat("a", 40), UserRevision: strings.Repeat("b", 40), DataSHA256: strings.Repeat("c", 64), Action: "seed", Status: "ACTIVE", FixtureSHA256: "14e78b71c63069a3e97f17bd8b1951137fab84237c0dc25869cf12a4bfac5598"}}
	before, after := "ABSENT", "NEW_USER"

	raw, _ := json.Marshal(g)
	lease := strings.Repeat("3", 64)
	key := fmt.Sprintf("%x", sha256.Sum256(pub))
	i, err := fixture.NewInspector(pub, func(context.Context) (fixture.Observation, error) {
		return fixture.Observation{Scope: g.Scope, Tier: "TEST", Role: "student", Isolated: true, DataReady: true}, nil
	}, d)
	if err != nil {
		t.Fatal(err)
	}
	approval := fmt.Sprintf(`{"schema":"fixture.approval.v1","owner":"ms-go-auth","lease_sha256":"%s","grant_key_sha256":"%s","permission":"student.%s","before":"%s","grant":%s}`, lease, key, g.Action, before, raw)
	a, err := i.BindAdmission(owner, func(context.Context) (string, []byte, error) { return lease, ed25519.Sign(priv, []byte(approval)), nil })
	if err != nil {
		t.Fatal(err)
	}

	file := []byte(`{"password":"t16-private-test-password"}`)
	r := fixture.Reviewed{Target: &fixture.Target{}, Principal: changeID, Variables: strings.Repeat("1", 64), Password: fmt.Sprintf("%x", sha256.Sum256(file)), Operation: "33333333-3333-4333-8333-333333333333", ProofFingerprint: fingerprint}
	sign := func(o string, k ed25519.PrivateKey) []byte {
		return ed25519.Sign(k, []byte(fmt.Sprintf(`{"owner":"ms-go-%s","decision":{"schema":"fixture.change.v1","lease_sha256":"%s","grant_key_sha256":"%s","variables_sha256":"%s","password_sha256":"%s","before":"%s","after":"%s","grant":%s}}`, o, lease, key, r.Variables, r.Password, before, after, raw)))
	}
	w, err := a.BindWriter(peer, func(context.Context, string) (fixture.Reviewed, []byte, []byte, error) {
		return r, sign("auth", priv), sign("user", other), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Prepare(ctx, raw, ed25519.Sign(grant, raw), lease, "student", "student@example.test", file)
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	service := TestSignup{Reservation: d, Store: testSignupStore{f.store, true}, Proof: f.proof, Roles: f.roles, CreateProfile: func(_ context.Context, id, principal string) error {
		calls++
		if id != c.DecisionID() || principal != changeID {
			return errT16Failure
		}
		return nil
	}}
	return service, c, file, d, f, &calls
}
func TestSignedFixtureSignup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	service, c, file, d, f, calls := signedSignupCase(t, ctx, signupProofFingerprint("student@example.test", "synthetic"))
	changeID := c.Allocation().Principal
	if service.Seed(ctx, c, "synthetic", []byte(`{"password":"different"}`)) == nil || d.used || f.proof.calls != 0 {
		t.Fatal("unreviewed input reached reservation")
	}
	if service.Seed(ctx, c, "synthetic", file) != nil || !d.used || *calls != 1 || !f.roles.ids[changeID] {
		t.Fatal("signed signup failed")
	}
	if service.Seed(ctx, c, "synthetic", file) == nil || *calls != 1 || f.proof.calls != 1 {
		t.Fatal("duplicate completion")
	}
}
