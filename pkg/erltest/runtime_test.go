//go:build erl_test_owner

package erltest

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	broker "github.com/example/auth-service/internal/infrastructure/messaging/nats"
)

func TestSignupTarget(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	target := SignupTarget{[32]byte{4}, netip.MustParsePrefix("10.20.30.0/24"), netip.MustParseAddr("10.20.30.2"), netip.MustParseAddr("10.20.30.3"), [32]byte(pub)}
	m := SignupMaterial{"test_0123456789abcdef", "synthetic", base64.StdEncoding.EncodeToString(priv), strings.Repeat("x", 32)}
	if !target.valid(true, m, Config{}) || target.valid(false, m, Config{}) || target.valid(true, m, Config{OwnerKey: pub}) {
		t.Fatal("key scope")
	}
	role, err := broker.NewRBACClientWithSignupProof(nil, "rbac.assign-role", "rbac.checkRole", m.RoleSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := role.(Roles); !ok {
		t.Fatal("missing signup role interface")
	}
	for _, change := range []func(*SignupTarget, *SignupMaterial){
		func(x *SignupTarget, _ *SignupMaterial) { x.Parent = [32]byte{} },
		func(x *SignupTarget, _ *SignupMaterial) { x.NATS = x.Identity },
		func(x *SignupTarget, _ *SignupMaterial) { x.NATS = netip.MustParseAddr("10.20.30.1") },
		func(x *SignupTarget, _ *SignupMaterial) { x.Identity = netip.MustParseAddr("10.20.31.2") },
		func(x *SignupTarget, _ *SignupMaterial) { x.Network = netip.MustParsePrefix("10.20.0.0/16") },
		func(x *SignupTarget, _ *SignupMaterial) { x.RolePublic[1] ^= 1 },
		func(_ *SignupTarget, y *SignupMaterial) { y.StoreUser = "admin" },
		func(_ *SignupTarget, y *SignupMaterial) { y.StorePassword = "" },
		func(_ *SignupTarget, y *SignupMaterial) { y.EmailCodeKey = "" },
		func(_ *SignupTarget, y *SignupMaterial) { y.RoleSigningKey = "" },
		func(_ *SignupTarget, y *SignupMaterial) {
			bad := append([]byte(nil), priv...)
			bad[0] ^= 1
			y.RoleSigningKey = base64.StdEncoding.EncodeToString(bad)
		},
	} {
		x, y := target, m
		change(&x, &y)
		if x.valid(true, y, Config{}) {
			t.Fatal("unsafe target")
		}
	}
	target.RolePublic = [32]byte{}
	if !target.valid(false, SignupMaterial{}, Config{}) || target.valid(false, m, Config{}) {
		t.Fatal("read scope")
	}
}

type signupFixture struct{ assignments, reads int }

func (f *signupFixture) AssignSignupRole(context.Context, string, string) error {
	f.assignments++
	return nil
}
func (f *signupFixture) CheckRole(context.Context, string, string) (bool, error) {
	f.reads++
	return true, nil
}

func TestSignupPorts(t *testing.T) {
	f := new(signupFixture)
	ctx := context.Background()
	live := true
	p := signupPorts{current: func(context.Context) bool { return live }, roles: f}
	id := "9be4b753-57a7-4f11-8d8d-bb93e56de461"
	email := "student@example.test"
	if p.AssignSignupRole(ctx, "student", id) == nil {
		t.Fatal("assignment without seed")
	}
	if _, e := p.ConsumeSignupProof(ctx, email, "1234", id); e == nil {
		t.Fatal("proof without seed")
	}
	if ok, e := p.CheckRole(ctx, id, "admin"); e == nil || ok {
		t.Fatal("other role")
	}
	if ok, e := p.CheckRole(ctx, id, "student"); e != nil || !ok {
		t.Fatal("student")
	}
	p.seed = true
	if _, e := p.ConsumeSignupProof(ctx, email, "1234", id); e == nil {
		t.Fatal("legacy fallback")
	}
	if p.AssignSignupRole(ctx, "student", id) != nil {
		t.Fatal("assignment")
	}
	live = false
	if _, e := p.ConsumeSignupProof(ctx, email, "1234", id); e == nil {
		t.Fatal("stale proof")
	}
	if p.AssignSignupRole(ctx, "student", id) == nil {
		t.Fatal("stale assignment")
	}
	if ok, e := p.CheckRole(ctx, id, "student"); e == nil || ok {
		t.Fatal("stale read")
	}
	if f.assignments != 1 || f.reads != 1 {
		t.Fatal("unexpected calls")
	}
	p.current = func(context.Context) bool { live = !live; return live }
	if ok, e := p.CheckRole(ctx, id, "student"); e == nil || ok || f.reads != 2 {
		t.Fatal("revocation during read")
	}
}

func TestRuntimeGuardRevoked(t *testing.T) {
	ctx := context.Background()
	initial := Observation{Tier: "TEST", Role: "student", Isolated: true, DataReady: true}
	target := SignupTarget{Parent: [32]byte{1}}
	for _, during := range []bool{false, true} {
		calls := 0
		c := Config{Guard: func(context.Context) (Observation, error) { calls++; return initial, nil }, Receipt: func(context.Context) (Receipt, error) { calls++; return Receipt{}, nil }}
		var stop func()
		current, closeNow := runtimeGuard(ctx, &c, initial, target, func(context.Context) (SignupTarget, error) {
			if during {
				stop()
			}
			return target, nil
		})
		stop = closeNow
		if current(ctx) == during {
			t.Fatal("guard")
		}
		stop()
		stop()
		prev := calls
		if current(ctx) {
			t.Fatal("still live")
		}
		if _, e := c.Guard(ctx); e == nil {
			t.Fatal("guard after close")
		}
		if _, e := c.Receipt(ctx); e == nil || calls != prev {
			t.Fatal("receipt after close")
		}
	}
}

func TestMaterialRedacted(t *testing.T) {
	o := Owner{emailKey: "synthetic"}
	if fmt.Sprintf("%+v %#v", o, &o) != "[redacted] [redacted]" {
		t.Fatal("owner format")
	}
	m := SignupMaterial{"test", "synthetic", "synthetic", "synthetic"}
	if _, err := json.Marshal(m); err == nil {
		t.Fatal("json")
	}
	if fmt.Sprintf("%+v %#v", m, &m) != "[redacted] [redacted]" {
		t.Fatal("format")
	}
}
