//go:build erl_test_owner

package usecase

import (
	"context"
	"regexp"
	"time"

	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"golang.org/x/crypto/bcrypt"
)

var registrationGrant = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

// TestRegistrationFingerprint matches CompleteEmailRegistration. The input
// is the single-use result of VerifyEmailCode, never the six-digit code.
func TestRegistrationFingerprint(key, grant string) (string, error) {
	if len(key) < 32 || !registrationGrant.MatchString(grant) {
		return "", errTestSignup
	}
	codes := EmailCodes{key: []byte(key)}
	defer clear(codes.key)
	return codes.digest("registration-operation", grant), nil
}

// SeedEmail retains the reviewed operation and principal. The TEST reservation
// precedes the one-shot grant consumption. Any uncertain result stays pending.
func (s TestSignup) SeedEmail(ctx context.Context, c fixture.Change, grant string, file []byte, key string, repo domain.VerificationRepository) error {
	a := c.Allocation()
	fp, e := TestRegistrationFingerprint(key, grant)
	if e != nil || fp != a.ProofFingerprint || repo == nil || s.Reservation == nil || s.Store == nil || s.Roles == nil || s.CreateProfile == nil || c.Grant().Action != "seed" || !c.Current(ctx) {
		return errTestSignup
	}
	password, e := c.Credential(file)
	if e != nil {
		return errTestSignup
	}
	defer clear(password)
	if len(password) > 72 || validatePassword(string(password)) != nil {
		return errTestSignup
	}
	hash, e := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if e != nil {
		return errTestSignup
	}
	defer clear(hash)
	if !c.Current(ctx) || s.Reservation.ApplyFixture(ctx, c) != nil {
		return errTestSignup
	}
	codes := EmailCodes{store: repo, key: []byte(key)}
	defer clear(codes.key)
	s.Proof = &emailReceipt{codes: &codes, hash: hash, change: c}
	return s.finish(ctx, c.Email(), c.DecisionID(), a, grant, password, func() bool { return c.Current(ctx) })
}

// Private to one synchronous finish call. No grant or code in a receipt.
type emailReceipt struct {
	codes  *EmailCodes
	hash   []byte
	change fixture.Change
	used   bool
}

func (r *emailReceipt) ConsumeSignupProof(ctx context.Context, email, grant, operation string) (*domain.SignupProofReceipt, error) {
	if r.used || r.codes == nil || r.change.Email() != email || r.change.Allocation().Operation != operation ||
		r.codes.digest("registration-operation", grant) != r.change.Allocation().ProofFingerprint || !r.change.Current(ctx) {
		return nil, errTestSignup
	}
	r.used = true
	now := time.Now().Unix()
	tuple, e := r.codes.call(ctx, "grant_consume", "registration", email, r.codes.digest("grant", grant), now)
	if e != nil || len(tuple) != 1 || !r.change.Current(ctx) {
		return nil, errTestSignup
	}
	expiry, ok := codeNumber(tuple[0])
	if n, float := tuple[0].(float64); float && n != float64(expiry) {
		return nil, errTestSignup
	}
	if !ok || expiry <= time.Now().Unix() || expiry > now+600 {
		return nil, errTestSignup
	}
	return &domain.SignupProofReceipt{OperationID: operation, Email: email, PasswordHash: string(r.hash), ExpiresAt: time.Unix(expiry, 0).UTC()}, nil
}
