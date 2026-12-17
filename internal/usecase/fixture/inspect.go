// Package fixture inspects a single disposable student inside the Auth owner.
// It cannot issue grants, create users, issue sessions or change status.
package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/auth-service/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

type State string

const (
	Absent   State = "ABSENT"
	Present  State = "PRESENT"
	Conflict State = "CONFLICT"
	Unknown  State = "UNKNOWN"
)

// Field order and explicit empty principal_id are part of fixture.test.v1.
type Scope struct {
	Namespace     string `json:"namespace"`
	RunID         string `json:"run_id"`
	AuthRevision  string `json:"auth_revision"`
	UserRevision  string `json:"user_revision"`
	DataSHA256    string `json:"data_sha256"`
	FixtureSHA256 string `json:"fixture_sha256"`
	PrincipalID   string `json:"principal_id"`
	Action        string `json:"action"`
	Status        string `json:"status"`
}

type Grant struct {
	Schema string `json:"schema"`
	Scope
	IssuedAt  int64 `json:"issued_at"`
	ExpiresAt int64 `json:"expires_at"`
}

// Guard belongs to the trusted composition. Independently recheck the held
// TEST lease, actual data source, reviewed inputs and owner revisions.
// Neither the request nor the signed statement can supply this observation.
type Guard func(context.Context) (Observation, error)

type Observation struct {
	Scope
	Tier, Role          string
	Isolated, DataReady bool
}

type Inspector struct {
	public ed25519.PublicKey
	guard  Guard
	reader domain.FixtureReader
	now    func() time.Time
}

var (
	errDenied    = errors.New("fixture inspection denied")
	namespace    = regexp.MustCompile(`^erl-[a-z0-9-]{1,59}$`)
	seedKey      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	emailPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:test|invalid)$`)
	uuid         = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	lowerHex     = regexp.MustCompile(`^[0-9a-f]+$`)
)

// NewInspector accepts an independently provisioned owner verification key.
// Never source this key from a request, local checkpoint or grant.
func NewInspector(public ed25519.PublicKey, guard Guard, reader domain.FixtureReader) (*Inspector, error) {
	if len(public) != ed25519.PublicKeySize || guard == nil || reader == nil {
		return nil, errDenied
	}
	point := [ed25519.PublicKeySize]byte(public)
	if point == [ed25519.PublicKeySize]byte{} || point == [ed25519.PublicKeySize]byte{1} {
		return nil, errDenied
	}
	return &Inspector{public: bytes.Clone(public), guard: guard, reader: reader, now: time.Now}, nil
}

func validHex(s string, n int) bool {
	return len(s) == n && lowerHex.MatchString(s) && strings.Trim(s, "0") != ""
}

func (g Grant) valid(key, email string) bool {
	if g.Schema != "fixture.test.v1" || !namespace.MatchString(g.Namespace) || !validHex(g.RunID, 32) ||
		!validHex(g.AuthRevision, 40) || !validHex(g.UserRevision, 40) || !validHex(g.DataSHA256, 64) ||
		g.IssuedAt <= 0 || g.ExpiresAt <= g.IssuedAt || g.ExpiresAt-g.IssuedAt > 300 ||
		(g.Status != "NEW_USER" && g.Status != "ACTIVE") || !seedKey.MatchString(key) ||
		len(email) > 254 || !emailPattern.MatchString(email) || strings.Contains(email, "..") || strings.Contains(email, ".@") {
		return false
	}
	sum := sha256.Sum256([]byte(key + "\x00" + email))
	if hex.EncodeToString(sum[:]) != g.FixtureSHA256 {
		return false
	}
	if g.Action == "seed" {
		return g.PrincipalID == ""
	}
	return (g.Action == "reuse" || (g.Action == "activate" && g.Status == "ACTIVE")) &&
		uuid.MatchString(g.PrincipalID) && strings.Trim(g.PrincipalID, "0-") != ""
}

func (i *Inspector) current(ctx context.Context, g Grant) bool {
	if ctx.Err() != nil {
		return false
	}
	obs, err := i.guard(ctx)
	now := i.now().Unix()
	return err == nil && ctx.Err() == nil && now >= g.IssuedAt && now < g.ExpiresAt &&
		obs.Tier == "TEST" && obs.Role == "student" && obs.Isolated && obs.DataReady && obs.Scope == g.Scope
}

// Inspect reports only the Auth side. The caller must separately check User
// for the identical grant. An observation never authorizes dispatch by itself.
func (i *Inspector) Inspect(ctx context.Context, g Grant, signature []byte, key, email string, password []byte) (State, error) {
	if i == nil || i.now == nil || ctx == nil || ctx.Err() != nil || !g.valid(key, email) ||
		len(password) < 8 || len(password) > 72 || !utf8.Valid(password) || bytes.IndexByte(password, 0) >= 0 {
		return Unknown, errDenied
	}
	now := i.now()
	if _, ok := ctx.Deadline(); !ok || now.Unix() < g.IssuedAt || now.Unix() >= g.ExpiresAt {
		return Unknown, errDenied
	}
	signed, err := json.Marshal(g)
	if err != nil || !ed25519.Verify(i.public, signed, signature) {
		return Unknown, errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Unix(g.ExpiresAt, 0).Sub(now))
	defer cancel()
	if !i.current(ctx, g) {
		return Unknown, errDenied
	}
	account, err := i.reader.ReadFixture(ctx, email)
	if ctx.Err() != nil {
		return Unknown, errDenied
	}
	state := classify(g, email, password, account, err)
	if !i.current(ctx, g) {
		return Unknown, errDenied
	}
	if state != Absent && state != Present {
		return state, errDenied
	}
	return state, nil
}

func classify(g Grant, email string, password []byte, account *domain.AuthUser, err error) State {
	if account == nil && err == domain.ErrNotFound {
		if g.Action == "seed" {
			return Absent
		}
		return Conflict
	}
	if err == domain.ErrFixtureConflict {
		return Conflict
	}
	if err != nil || account == nil {
		return Unknown
	}
	if g.Action == "seed" || account.ID != g.PrincipalID || account.Email != email || !account.EmailVerified || account.PasswordHash == nil {
		return Conflict
	}
	// Reject corrupt or unexpectedly expensive hashes before doing CPU work.
	if len(*account.PasswordHash) != 60 {
		return Unknown
	}
	hash := []byte(*account.PasswordHash)
	defer clear(hash)
	cost, err := bcrypt.Cost(hash)
	if err != nil || cost > 12 {
		return Unknown
	}
	switch bcrypt.CompareHashAndPassword(hash, password) {
	case nil:
		return Present
	case bcrypt.ErrMismatchedHashAndPassword:
		return Conflict
	default:
		return Unknown
	}
}
