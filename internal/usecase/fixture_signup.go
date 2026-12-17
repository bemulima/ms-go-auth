//go:build erl_test_owner

package usecase

import (
	"context"
	"errors"
	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"golang.org/x/crypto/bcrypt"
	"strings"
	"time"
)

var errTestSignup = errors.New("TEST signup unverified")

// TestSignup is composed privately by the owner. ApplyFixture must reserve
// the decision and operation together on the same TEST database as Store.
// CreateProfile must run the User owner's guarded seed for this decision and
// confirm its receipt and NEW_USER state. Never substitute normal CreateUser.
type TestSignup struct {
	Reservation interface {
		ApplyFixture(context.Context, fixture.Change) error
	}
	Store domain.SignupCompletionRepository
	Proof domain.SignupProofConsumer
	Roles interface {
		domain.SignupRoleProvisioner
		CheckRole(context.Context, string, string) (bool, error)
	}
	CreateProfile func(ctx context.Context, decisionID, principal string) error
}

// Seed starts exactly once. Every non-nil result requires owner reconciliation.
// It never issues tokens, performs password repair or activates the account.
func (s TestSignup) Seed(ctx context.Context, c fixture.Change, proof string, file []byte) error {
	password, e := c.Credential(file)
	if e != nil {
		return errTestSignup
	}
	defer clear(password)
	proof = strings.TrimSpace(proof)
	a := c.Allocation()
	if s.Reservation == nil || s.Store == nil || s.Proof == nil || s.Roles == nil || s.CreateProfile == nil || proof == "" || len(password) == 0 || len(password) > 72 || c.Grant().Action != "seed" || !c.Current(ctx) || signupProofFingerprint(c.Email(), proof) != a.ProofFingerprint {
		return errTestSignup
	}
	if s.Reservation.ApplyFixture(ctx, c) != nil {
		return errTestSignup
	}
	return s.finish(ctx, c.Email(), c.DecisionID(), a, proof, password, func() bool { return c.Current(ctx) })
}

// All external acknowledgements are required. No partial result is success.
func (s TestSignup) finish(ctx context.Context, email, id string, a fixture.Reviewed, proof string, password []byte, current func() bool) error {
	matches := func(op *domain.SignupCompletion) bool {
		return op != nil && op.OperationID == a.Operation && op.PrincipalID == a.Principal && op.Email == email && op.ProofFingerprint == a.ProofFingerprint
	}
	if !current() {
		return errTestSignup
	}
	op, e := s.Store.FindSignupCompletionByPrincipal(ctx, a.Principal)
	if e != nil || !matches(op) || op.State != domain.SignupPending || !current() {
		return errTestSignup
	}
	rec, e := s.Proof.ConsumeSignupProof(ctx, email, proof, a.Operation)
	if e != nil || rec == nil || rec.OperationID != a.Operation || rec.Email != email || !rec.ExpiresAt.After(time.Now()) || bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), password) != nil || !current() || !rec.ExpiresAt.After(time.Now()) {
		return errTestSignup
	}
	op, e = s.Store.StoreSignupReceipt(ctx, a.Operation, rec)
	if e != nil || !matches(op) || op.State != domain.SignupVerified || op.PasswordHash != rec.PasswordHash || op.ReceiptExpiresAt == nil || !op.ReceiptExpiresAt.Equal(rec.ExpiresAt) {
		return errTestSignup
	}
	valid := func() bool { return current() && rec.ExpiresAt.After(time.Now()) }
	if !valid() {
		return errTestSignup
	}
	user, e := s.Store.EnsureSignupPrincipal(ctx, a.Operation)
	if e != nil || !signupPrincipalMatches(op, user) || !user.EmailVerified || !valid() {
		return errTestSignup
	}
	if s.CreateProfile(ctx, id, a.Principal) != nil || !valid() {
		return errTestSignup
	}
	if s.Roles.AssignSignupRole(ctx, a.Principal, a.Operation) != nil || !valid() {
		return errTestSignup
	}
	ok, e := s.Roles.CheckRole(ctx, a.Principal, signupRole)
	if e != nil || !ok || !valid() {
		return errTestSignup
	}
	won, e := s.Store.CompleteSignup(ctx, a.Operation, time.Now().UTC(), true)
	if e != nil || !won || !valid() {
		return errTestSignup
	}
	op, e = s.Store.FindSignupCompletionByPrincipal(ctx, a.Principal)
	if e != nil || !matches(op) || op.State != domain.SignupCompleted || !signupPrincipalMatches(op, user) || !user.EmailVerified || !valid() {
		return errTestSignup
	}
	return nil
}
