package usecase

import (
	"context"
	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"strings"
	"testing"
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
