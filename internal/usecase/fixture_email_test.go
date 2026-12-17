//go:build erl_test_owner

package usecase

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/example/auth-service/internal/domain"
)

type testRegistrationStore struct {
	digest   string
	expires  any
	attempts int
}

func (s *testRegistrationStore) Execute(_ context.Context, action string, args []interface{}) ([]interface{}, error) {
	if args[0] != "registration" || args[1] != "student@example.test" {
		return nil, errTestSignup
	}
	if action == "code_verify" && len(args) == 5 {
		s.digest = args[4].(string)
		return []interface{}{"ok", []interface{}{}}, nil
	}
	if action != "grant_consume" || len(args) != 4 {
		return nil, errTestSignup
	}
	s.attempts++
	if args[2] != s.digest || s.digest == "" {
		return []interface{}{"invalid_grant"}, nil
	}
	s.digest = ""
	return []interface{}{"ok", []interface{}{s.expires}}, nil
}

func TestSignedEmailRegistration(t *testing.T) {
	for _, mode := range []string{"ok", "expired", "fraction", "unbounded", "invalid", "other", "substituted", "wrong-file"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			const email = "student@example.test"
			key := strings.Repeat("x", 32)
			store := &testRegistrationStore{expires: time.Now().Unix() + 240}
			service := authService{codes: &EmailCodes{key: []byte(key), store: store}}
			grant, e := service.VerifyEmailCode(ctx, "registration", email, "123456")
			if e != nil {
				t.Fatal("synthetic verification")
			}
			fp, e := TestRegistrationFingerprint(key, grant)
			if e != nil || fp != service.codes.digest("registration-operation", grant) {
				t.Fatal("fingerprint")
			}
			s, c, file, d, f, calls := signedSignupCase(t, ctx, fp)
			switch mode {
			case "expired":
				store.expires = time.Now().Unix() - 1
			case "fraction":
				store.expires = float64(time.Now().Unix()) + 90.5
			case "unbounded":
				store.expires = time.Now().Unix() + 3600
			case "invalid":
				store.digest = ""
			case "substituted":
				if grant[0] == 'a' {
					grant = "b" + grant[1:]
				} else {
					grant = "a" + grant[1:]
				}
				if _, err := TestRegistrationFingerprint(key, grant); err != nil {
					t.Fatal("invalid substitution fixture")
				}
			case "other":
				grant = "123456"
			case "wrong-file":
				file = []byte("{}")
			}
			apply := func() error { return s.SeedEmail(ctx, c, grant, file, key, store) }
			err := apply()
			if f.proof.calls != 0 {
				t.Fatal("legacy fallback")
			}
			if mode == "other" || mode == "substituted" || mode == "wrong-file" {
				if err == nil || d.used || store.attempts != 0 {
					t.Fatal("invalid input reached reservation")
				}
				return
			}
			a := c.Allocation()
			op, e := f.store.FindSignupCompletionByPrincipal(ctx, a.Principal)
			if e != nil || op == nil || op.OperationID != a.Operation || op.ProofFingerprint != fp || store.attempts != 1 {
				t.Fatal("reservation")
			}
			if mode == "ok" {
				if err != nil || op.State != domain.SignupCompleted || *calls != 1 || !f.roles.ids[a.Principal] {
					t.Fatal("completion")
				}
			} else if err == nil || op.State != domain.SignupPending || *calls != 0 || f.roles.ids[a.Principal] {
				t.Fatal("unexpected provisioning")
			}
			if apply() == nil || store.attempts != 1 {
				t.Fatal("duplicate consume")
			}
		})
	}
}
