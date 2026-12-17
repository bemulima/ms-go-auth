//go:build erl_test_owner

package erltest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	broker "github.com/example/auth-service/internal/infrastructure/messaging/nats"
	store "github.com/example/auth-service/internal/infrastructure/persistence/tarantool"
	"github.com/example/auth-service/internal/usecase"
	"github.com/nats-io/nats.go"
	"gorm.io/gorm"
)

// SignupTarget comes from the supervisor's live container observations.
// Parent binds the held operation and the reviewed container identities.
// Use literal addresses only. The runner must have only the internal network.
type SignupTarget struct {
	Parent         [32]byte
	Network        netip.Prefix
	NATS, Identity netip.Addr
	RolePublic     [32]byte
}

// SignupMaterial is provided privately only for seed. Never serialize it.
type SignupMaterial struct {
	StoreUser, StorePassword, RoleSigningKey, EmailCodeKey string
}

func (SignupMaterial) MarshalJSON() ([]byte, error) { return nil, denied }
func (SignupMaterial) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[redacted]")) }

func (Owner) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[redacted]")) }

type ObserveSignup func(context.Context) (SignupTarget, error)

var testUser = regexp.MustCompile("^test_[0-9a-f]{16}$")

func (t SignupTarget) valid(seed bool, m SignupMaterial, c Config) bool {
	if t.Parent == [32]byte{} || !t.Network.IsValid() || t.Network != t.Network.Masked() || !t.Network.Addr().Is4() || t.Network.Bits() != 24 || !t.Network.Addr().IsPrivate() || t.NATS == t.Identity {
		return false
	}
	for _, a := range []netip.Addr{t.NATS, t.Identity} {
		if !a.Is4() || !t.Network.Contains(a) || a.As4()[3] < 2 || a.As4()[3] == 255 {
			return false
		}
	}
	if !seed {
		return m == (SignupMaterial{}) && t.RolePublic == [32]byte{}
	}
	if len(m.EmailCodeKey) < 32 || m.EmailCodeKey == m.RoleSigningKey || m.EmailCodeKey == m.StorePassword || !testUser.MatchString(m.StoreUser) || m.StorePassword == "" || len(m.RoleSigningKey) != base64.StdEncoding.EncodedLen(ed25519.PrivateKeySize) {
		return false
	}
	for _, k := range []ed25519.PublicKey{c.GrantKey, c.OwnerKey, c.PeerKey} {
		if bytes.Equal(k, t.RolePublic[:]) {
			return false
		}
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(m.RoleSigningKey)
	defer clear(raw)
	if e != nil || len(raw) != ed25519.PrivateKeySize || !bytes.Equal(raw[32:], t.RolePublic[:]) {
		return false
	}
	derived := ed25519.NewKeyFromSeed(raw[:32])
	defer clear(derived)
	return bytes.Equal(derived, raw)
}

type signupPorts struct {
	current func(context.Context) bool
	seed    bool
	roles   Roles
}

// BindRuntime never accepts a legacy verification proof.
func (p *signupPorts) ConsumeSignupProof(context.Context, string, string, string) (*ProofReceipt, error) {
	return nil, denied
}

func (m SignupMaterial) RegistrationFingerprint(grant string) (string, error) {
	return usecase.TestRegistrationFingerprint(m.EmailCodeKey, grant)
}

func (p *signupPorts) AssignSignupRole(ctx context.Context, id, op string) error {
	if !p.seed || !p.current(ctx) || p.roles.AssignSignupRole(ctx, id, op) != nil || !p.current(ctx) {
		return denied
	}
	return nil
}

func (p *signupPorts) CheckRole(ctx context.Context, id, role string) (bool, error) {
	if role != "student" || !p.current(ctx) {
		return false, denied
	}
	ok, e := p.roles.CheckRole(ctx, id, role)
	if e != nil || !p.current(ctx) {
		return false, denied
	}
	return ok, nil
}

// BindRuntime consumes an already attested dedicated TEST pool. It exposes
// neither the signup signer nor a general-purpose NATS or Tarantool client.
// Reuse and activation require empty material and only support role readback.
func BindRuntime(ctx context.Context, db *gorm.DB, c Config, expected SignupTarget, m SignupMaterial, observe ObserveSignup) (*Owner, func(), error) {
	if ctx == nil || ctx.Err() != nil || db == nil || observe == nil || c.Guard == nil || c.Proof != nil || c.Roles != nil {
		return nil, nil, denied
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, nil, denied
	}
	original := c.Guard
	initial, e := original(ctx)
	seed := initial.Action == "seed"
	if e != nil || (!seed && initial.Action != "reuse" && initial.Action != "activate") || initial.Tier != "TEST" || !initial.Isolated || !initial.DataReady || initial.Role != "student" || !expected.valid(seed, m, c) {
		return nil, nil, denied
	}
	if c.Receipt == nil {
		return nil, nil, denied
	}
	current, revoke := runtimeGuard(ctx, &c, initial, expected, observe)
	p := &signupPorts{current: current}
	c.Roles, c.Proof = p, p
	owner, e := Bind(db, c)
	if e != nil || !current(ctx) {
		return nil, nil, denied
	}
	timeout := min(3*time.Second, time.Until(deadline))
	if timeout <= 0 {
		return nil, nil, denied
	}
	nc, e := nats.Connect("nats://"+expected.NATS.String()+":4222", nats.NoReconnect(), nats.Timeout(timeout))
	if e != nil {
		return nil, nil, denied
	}
	var client *store.Client
	closeAll := sync.OnceFunc(func() {
		revoke()
		nc.Close()
		if client != nil {
			_ = client.Close()
		}
	})
	success := false
	defer func() {
		if !success {
			closeAll()
		}
	}()
	if !current(ctx) {
		return nil, nil, denied
	}
	rc, e := broker.NewRBACClientWithSignupProof(nc, "rbac.assign-role", "rbac.checkRole", m.RoleSigningKey)
	if e != nil {
		return nil, nil, denied
	}
	p.roles, ok = rc.(Roles)
	if !ok {
		return nil, nil, denied
	}
	if seed {
		connect, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		client, e = store.Connect(connect, store.ConnectionConfig{Address: expected.Identity.String() + ":3301", User: m.StoreUser, Password: m.StorePassword, RequestTimeout: 3 * time.Second})
		if e != nil {
			return nil, nil, denied
		}
		p.seed = true
		owner.emailStore = client
		owner.emailKey = m.EmailCodeKey
	}
	if !current(ctx) || !nc.IsConnected() {
		return nil, nil, denied
	}
	success = true
	return owner, closeAll, nil
}

func runtimeGuard(ctx context.Context, c *Config, initial Observation, expected SignupTarget, observe ObserveSignup) (func(context.Context) bool, func()) {
	original, receipt := c.Guard, c.Receipt
	var closed atomic.Bool
	current := func(child context.Context) bool {
		if closed.Load() || child == nil || child.Err() != nil || ctx.Err() != nil {
			return false
		}
		actual, e := observe(child)
		if e != nil || actual != expected || closed.Load() {
			return false
		}
		now, e := original(child)
		return e == nil && now == initial && !closed.Load() && child.Err() == nil && ctx.Err() == nil
	}
	c.Guard = func(child context.Context) (Observation, error) {
		if !current(child) {
			return Observation{}, denied
		}
		return initial, nil
	}

	c.Receipt = func(child context.Context) (Receipt, error) {
		if !current(child) {
			return Receipt{}, denied
		}
		r, e := receipt(child)
		if e != nil || !current(child) {
			return Receipt{}, denied
		}
		return r, nil
	}
	return current, func() { closed.Store(true) }
}
