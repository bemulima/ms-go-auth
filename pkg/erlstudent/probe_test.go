//go:build erl_student_test

package erlstudent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"strings"
	"testing"
	"time"
)

type storage struct{ err error }

func (s *storage) ReadFixture(context.Context, string) (*domain.AuthUser, error) { return nil, s.err }

func TestCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pub, priv, _ := ed25519.GenerateKey(nil)
	owner, approval, _ := ed25519.GenerateKey(nil)
	response, signer, _ := ed25519.GenerateKey(nil)
	email := "student-abc@example.test"
	lease, nonce := strings.Repeat("a", 64), strings.Repeat("b", 64)
	now := time.Now().Unix()
	g := fixture.Grant{Schema: "fixture.test.v1", IssuedAt: now - 1, ExpiresAt: now + 60, Scope: fixture.Scope{Namespace: "erl-erl-accept-86", RunID: strings.Repeat("a", 32), AuthRevision: strings.Repeat("b", 40), UserRevision: strings.Repeat("c", 40), DataSHA256: strings.Repeat("d", 64), FixtureSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("student-v1\x00"+email))), Action: "seed", Status: "NEW_USER"}}
	raw, _ := json.Marshal(g)
	sig := ed25519.Sign(priv, raw)
	statement := fmt.Sprintf(`{"schema":"fixture.approval.v1","owner":"ms-go-auth","lease_sha256":"%s","grant_key_sha256":"%x","permission":"student.seed","before":"ABSENT","grant":%s}`, lease, sha256.Sum256(pub), raw)
	current := ed25519.Sign(approval, []byte(statement))
	db := &storage{domain.ErrNotFound}
	i, err := fixture.NewInspector(pub, func(context.Context) (Observation, error) {
		return Observation{Scope: g.Scope, Tier: "TEST", Role: "student", Isolated: true, DataReady: true}, nil
	}, db)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := bind(i, pub, owner, signer, func(context.Context) (string, []byte, error) { return lease, current, nil })
	if err != nil {
		t.Fatal(err)
	}
	check := func() (string, error) { return probe.Check(ctx, nonce, lease, raw, sig, email, []byte("fixture-only")) }
	proof, err := check()
	data, _ := hex.DecodeString(proof)
	msg := fmt.Sprintf("erl-student-absence.v1\nms-go-auth\n%s\n%s\n%x", nonce, lease, sha256.Sum256(raw))
	if err != nil || !ed25519.Verify(response, []byte(msg), data) {
		t.Fatal("missing proof", err)
	}
	for _, change := range []func(){func() { db.err = denied }, func() { db.err = nil }, func() { db.err = domain.ErrNotFound; current[0] ^= 1 }, func() { current[0] ^= 1; sig[0] ^= 1 }} {
		change()
		if s, err := check(); s != "" || err == nil {
			t.Fatal("unverified absence")
		}
	}
}

func TestRedacted(t *testing.T) {
	if fmt.Sprintf("%#v", &Probe{}) != "[redacted]" {
		t.Fatal("probe formatting")
	}
}
