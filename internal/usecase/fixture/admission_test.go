package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/example/auth-service/internal/domain"
	"golang.org/x/crypto/bcrypt"
	"strings"
	"testing"
	"time"
)

// Denial must happen before storage, or suppress the result if authority is lost.
func TestSignedOwnerAdmission(t *testing.T) {
	for _, name := range strings.Fields(`seed reuse activate no-approval wrong-owner wrong-permission wrong-before wrong-grant
    different-lease revoked stale mismatched-key missing-deadline malformed-grant noncanonical duplicate invalid-signature
    lease-lost after-read`) {
		t.Run(name, func(t *testing.T) {
			h := fresh(t)
			if name == "reuse" || name == "activate" {
				h.grant.Action = name
				h.grant.PrincipalID = testID
				h.obs.Scope = h.grant.Scope
				digest, e := bcrypt.GenerateFromPassword(h.password, bcrypt.MinCost)
				if e != nil {
					t.Fatal(e)
				}
				hash := string(digest)
				h.reader.account = &domain.AuthUser{ID: testID, Email: testEmail, EmailVerified: true, PasswordHash: &hash}
				h.reader.err = nil
			}
			inspector, grantSigner, g := h.inspector, h.key, h.grant
			reads := func() int { return h.reader.calls }
			grantKey := inspector.public
			pub, signer, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(signer)
			lease := strings.Repeat("3", 64)
			calls := 0
			current := func(c context.Context) (string, []byte, error) {
				calls++
				if name == "revoked" || name == "after-read" && calls >= 2 {
					return "", nil, errors.New("private policy failure")
				}
				held := lease
				if name == "lease-lost" && calls > 1 {
					held = strings.Repeat("4", 64)
				}
				if name == "no-approval" {
					return held, nil, nil
				}
				msg, e := approvalBytes(g, lease, grantKey)
				if e != nil {
					t.Fatal(e)
				}
				if name == "wrong-owner" {
					msg = bytes.ReplaceAll(msg, []byte("ms-go-auth"), []byte("ms-go-user"))
				}
				if name == "wrong-permission" {
					msg = bytes.ReplaceAll(msg, []byte("student.seed"), []byte("student.activate"))
				}
				if name == "wrong-before" {
					msg = bytes.ReplaceAll(msg, []byte("ABSENT"), []byte("NEW_USER"))
				}
				if name == "wrong-grant" {
					msg = bytes.ReplaceAll(msg, []byte("erl-fixture"), []byte("erl-different"))
				}
				if name == "different-lease" {
					msg = bytes.ReplaceAll(msg, []byte(lease), []byte(strings.Repeat("4", 64)))
				}
				if name == "mismatched-key" {
					msg, _ = approvalBytes(g, lease, pub)
				}
				if name == "stale" {
					expired := g
					expired.ExpiresAt--
					msg, _ = approvalBytes(expired, lease, grantKey)
				}
				return held, ed25519.Sign(signer, msg), nil
			}
			r, e := inspector.BindAdmission(pub, current)
			if e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(g)
			if name == "noncanonical" {
				raw = append(raw, '\n')
			}
			if name == "malformed-grant" {
				raw = []byte("{")
			}
			if name == "duplicate" {
				raw = append([]byte(`{"schema":"fixture.test.v1",`), raw[1:]...)
			}
			sig := ed25519.Sign(grantSigner, raw)
			if name == "invalid-signature" {
				sig[0] ^= 1
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if name == "missing-deadline" {
				ctx = context.Background()
			}
			got, e := r.Read(ctx, raw, sig, lease, "student", testEmail, h.password)
			switch name {
			case "seed", "reuse", "activate":
				want := string(Present)
				if name == "seed" {
					want = string(Absent)
				}
				if e != nil || got != want || calls < 2 || reads() == 0 {
					t.Fatalf("unexpected owner result %s calls=%d", got, calls)
				}
			default:
				if got != string(Unknown) || e != errDenied {
					t.Fatal("unconfirmed read exposed state")
				}
				if name == "after-read" || name == "lease-lost" {
					if reads() != 1 || calls != 2 {
						t.Fatal("lost authority not rechecked")
					}
				} else if reads() != 0 {
					t.Fatal("lookup before permission")
				}
				if strings.Contains(" missing-deadline malformed-grant noncanonical duplicate invalid-signature ", " "+name+" ") && calls != 0 {
					t.Fatal("invalid request reached policy")
				}
			}
		})
	}
}

func TestAdmissionRequiresIndependentOwner(t *testing.T) {
	inspector := fresh(t).inspector
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	current := func(context.Context) (string, []byte, error) { t.Fatal("unexpected read"); return "", nil, nil }
	for _, p := range []ed25519.PublicKey{nil, pub[:31], inspector.public, make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		if r, e := inspector.BindAdmission(p, current); e == nil || r != nil {
			t.Fatal("accepted invalid authority key")
		}
	}
	if r, e := inspector.BindAdmission(pub, nil); e == nil || r != nil {
		t.Fatal("accepted missing policy")
	}
}
