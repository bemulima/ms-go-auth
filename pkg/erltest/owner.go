//go:build erl_test_owner

// Package erltest composes a single private owner for the isolated TEST runner.
// No server registration, credentials, command line or connection discovery.
package erltest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/example/auth-service/internal/domain"
	pg "github.com/example/auth-service/internal/infrastructure/persistence/postgres"
	"github.com/example/auth-service/internal/usecase"
	"github.com/example/auth-service/internal/usecase/fixture"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var denied = errors.New("TEST owner not verified")

type Scope = fixture.Scope
type Observation = fixture.Observation
type Allocation = fixture.Reviewed
type Receipt = pg.ReceiptQuery
type ProofReceipt = domain.SignupProofReceipt
type Roles interface {
	domain.SignupRoleProvisioner
	CheckRole(context.Context, string, string) (bool, error)
}
type Proof interface {
	ConsumeSignupProof(context.Context, string, string, string) (*ProofReceipt, error)
}

type Config struct {
	GrantKey, OwnerKey, PeerKey ed25519.PublicKey
	Guard                       fixture.Guard
	Approval                    fixture.CurrentApproval
	Decisions                   fixture.Decisions
	Receipt                     pg.CurrentReceipt
	Proof                       Proof
	Roles                       Roles
}
type Owner struct {
	emailStore         domain.VerificationRepository
	emailKey           string
	pool               *sql.DB
	grant, owner, peer ed25519.PublicKey
	reader             *fixture.AdmissionReader
	writer             *fixture.Writer
	target             *pg.FixtureTarget
	receipt            pg.CurrentReceipt
	signup             usecase.TestSignup
}

// Bind requires one dedicated, independently attested database. The read
// adapter opens read-only transactions against that same pool.
func Bind(db *gorm.DB, c Config) (*Owner, error) {
	if c.Receipt == nil || c.Decisions == nil || c.Proof == nil || c.Roles == nil {
		return nil, denied
	}
	t, e := pg.BindFixtureTarget(db)
	if e != nil {
		return nil, denied
	}
	read, e := pg.NewFixtureReader(db)
	if e != nil {
		return nil, denied
	}
	i, e := fixture.NewInspector(c.GrantKey, c.Guard, read)
	if e != nil {
		return nil, denied
	}
	r, e := i.BindAdmission(c.OwnerKey, c.Approval)
	if e != nil {
		return nil, denied
	}
	w, e := r.BindWriter(c.PeerKey, func(ctx context.Context, id string) (Allocation, []byte, []byte, error) {
		a, s1, s2, err := c.Decisions(ctx, id)
		a.Target = t.Identity()
		return a, s1, s2, err
	})
	if e != nil {
		return nil, denied
	}
	o := &Owner{pool: db.Statement.ConnPool.(*sql.DB), grant: bytes.Clone(c.GrantKey), owner: bytes.Clone(c.OwnerKey), peer: bytes.Clone(c.PeerKey), reader: r, writer: w, target: t, receipt: c.Receipt}
	repo := pg.NewAuthUserRepository(db.Session(&gorm.Session{NewDB: true, Logger: logger.Discard}))
	store, ok := repo.(domain.SignupCompletionRepository)
	if !ok {
		return nil, denied
	}
	o.signup = usecase.TestSignup{Store: store, Roles: c.Roles, Proof: c.Proof}
	return o, nil
}
func (o *Owner) Read(ctx context.Context, raw, sig []byte, lease, key, email string, password []byte) (string, error) {
	if len(raw) > 1024 || o == nil || o.reader == nil {
		return "", denied
	}
	raw = bytes.Clone(raw)
	defer clear(raw)
	state, e := o.reader.Read(ctx, raw, sig, lease, key, email, password)
	if e != nil {
		return "", denied
	}
	if state == string(fixture.Present) {
		var g fixture.Grant
		if json.Unmarshal(raw, &g) != nil || o.student(ctx, g.PrincipalID) != nil {
			return "", denied
		}
	}
	return state, nil
}

// Confirm checks the protected intent on each read. A marker alone never
// substitutes for independent readback of role, credentials and status.
func (o *Owner) Confirm(ctx context.Context, id, lease, principal, action string) error {
	if o == nil || o.receipt == nil {
		return denied
	}
	return o.target.ConfirmFixtureCommit(ctx, func(c context.Context) (Receipt, error) {
		q, e := o.receipt(c)
		if e != nil || q.Decision != id || q.OriginalLease != lease || q.Principal != principal || q.Action != action {
			return Receipt{}, denied
		}
		q.Target = o.target.Identity()
		return q, nil
	})
}

type reservation struct {
	target *pg.FixtureTarget
	check  func() bool
}

func (r reservation) ApplyFixture(ctx context.Context, c fixture.Change) error {
	return r.target.ApplyChecked(ctx, c, r.check)
}
func (o *Owner) Seed(ctx context.Context, raw, sig []byte, lease, key, email, id, principal, proof string, file []byte, check, live func() bool, profile func(context.Context, string, string) error) error {
	if o == nil || o.writer == nil || check == nil || live == nil || profile == nil {
		return denied
	}
	c, e := o.writer.Prepare(ctx, raw, sig, lease, key, email, file)
	if e != nil || c.DecisionID() != id || c.Allocation().Principal != principal {
		return denied
	}
	c = c.WithSupervisor(live)
	s := o.signup
	s.Reservation = reservation{o.target, check}
	s.CreateProfile = profile
	if o.emailStore != nil {
		return s.SeedEmail(ctx, c, proof, file, o.emailKey, o.emailStore)
	}
	return s.Seed(ctx, c, proof, file)
}
func (o *Owner) student(ctx context.Context, principal string) error {
	if o == nil || o.signup.Roles == nil || ctx == nil || ctx.Err() != nil {
		return denied
	}
	ok, err := o.signup.Roles.CheckRole(ctx, principal, "student")
	if err != nil || !ok || ctx.Err() != nil {
		return denied
	}
	return nil
}

// Matches and SamePool compare composition identities without exposing the pool.
func (o *Owner) Matches(grant, owner, peer ed25519.PublicKey) bool {
	return o != nil && o.pool != nil && bytes.Equal(o.grant, grant) && bytes.Equal(o.owner, owner) && bytes.Equal(o.peer, peer)
}
func (o *Owner) SamePool(other *Owner) bool {
	return o != nil && other != nil && o.pool != nil && o.pool == other.pool
}
