//go:build erl_student_test

// Package erlstudent exposes only a signed absence check to the TEST supervisor.
package erlstudent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	pg "github.com/example/auth-service/internal/infrastructure/persistence/postgres"
	"github.com/example/auth-service/internal/usecase/fixture"
	"gorm.io/gorm"
)

type Observation = fixture.Observation
type Scope = fixture.Scope
type Probe struct {
	reader *fixture.AdmissionReader
	signer ed25519.PrivateKey
}

var denied = errors.New("student absence unverified")

// Bind uses the service's own pool. Guard and current must be independent of
// the request. The response key is separate from both authorization keys.
func Bind(db *gorm.DB, grant, owner ed25519.PublicKey, signer ed25519.PrivateKey, guard fixture.Guard, current fixture.CurrentApproval) (*Probe, error) {
	if db == nil {
		return nil, denied
	}
	reader, err := pg.NewFixtureReader(db)
	if err != nil {
		return nil, denied
	}
	i, err := fixture.NewInspector(grant, guard, reader)
	if err != nil {
		return nil, denied
	}
	return bind(i, grant, owner, signer, current)
}

func bind(i *fixture.Inspector, grant, owner ed25519.PublicKey, signer ed25519.PrivateKey, current fixture.CurrentApproval) (*Probe, error) {
	if len(signer) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(signer.Seed()), signer) || bytes.Equal(signer[32:], grant) || bytes.Equal(signer[32:], owner) {
		return nil, denied
	}
	r, err := i.BindAdmission(owner, current)
	if err != nil {
		return nil, denied
	}
	return &Probe{r, bytes.Clone(signer)}, nil
}

// Check emits no positive proof on a conflict, missing permission or storage error.
func (p *Probe) Check(ctx context.Context, challenge, lease string, raw, signature []byte, email string, password []byte) (string, error) {
	if p == nil || p.reader == nil || len(raw) > 1024 || len(challenge) != 64 {
		return "", denied
	}
	decoded, err := hex.DecodeString(challenge)
	if err != nil || hex.EncodeToString(decoded) != challenge || bytes.Equal(decoded, make([]byte, 32)) {
		return "", denied
	}
	raw = bytes.Clone(raw)
	var g fixture.Grant
	if json.Unmarshal(raw, &g) != nil || g.Action != "seed" || g.Status != "NEW_USER" || g.PrincipalID != "" {
		return "", denied
	}
	state, err := p.reader.Read(ctx, raw, signature, lease, "student-v1", email, password)
	if err != nil || state != "ABSENT" || ctx.Err() != nil || time.Now().Unix() >= g.ExpiresAt {
		return "", denied
	}
	msg := fmt.Sprintf("erl-student-absence.v1\nms-go-auth\n%s\n%s\n%x", challenge, lease, sha256.Sum256(raw))
	return hex.EncodeToString(ed25519.Sign(p.signer, []byte(msg))), nil
}

// Do not render the signing key when formatting a supervisor for diagnostics.
func (Probe) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[redacted]")) }
