//go:build erl_test_owner

package repo

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"io"
	"strings"
	"testing"
	"time"
)

const changeID = "11111111-1111-4111-8111-111111111111"

type changeResult struct{ count int64 }

func (r changeResult) RowsAffected() (int64, error) { return r.count, nil }
func (changeResult) LastInsertId() (int64, error)   { return 0, nil }

type changeDriver struct {
	driver.Conn
	mode                                 string
	journal                              [4]driver.Value
	marked, committed, rollback, mutated bool
}

func (d *changeDriver) Driver() driver.Driver                        { return d }
func (d *changeDriver) Open(string) (driver.Conn, error)             { return d, nil }
func (d *changeDriver) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *changeDriver) Close() error                                 { return nil }
func (d *changeDriver) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	if o.ReadOnly || o.Isolation != driver.IsolationLevel(sql.LevelSerializable) {
		return nil, errors.New("isolation")
	}
	return d, nil
}
func (d *changeDriver) Commit() error {
	d.committed = true
	if d.mode == "lost" {
		return errors.New("unknown commit")
	}
	return nil
}
func (d *changeDriver) Rollback() error { d.rollback = true; return nil }
func (d *changeDriver) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.HasPrefix(q, "INSERT INTO public.erl_test_"):
		if d.committed || d.marked {
			return nil, errors.New("duplicate")
		}
		if len(args) != 4 {
			return nil, errors.New("bad insert")
		}
		for j, v := range args {
			d.journal[j] = v.Value
		}
		d.marked = true
	case !d.marked:
		return nil, errors.New("missing marker")
	case strings.Contains(q, "pg_advisory_xact_lock"):
	case strings.HasPrefix(q, "INSERT INTO"):
		d.mutated = true
	case strings.HasPrefix(q, "UPDATE"):
		if !strings.Contains(q, "is_active = TRUE") || !strings.Contains(q, "status =") || d.mode == "conflict" {
			return driver.RowsAffected(0), nil
		}
		d.mutated = true
	default:
		return nil, errors.New("unexpected query")
	}
	return changeResult{1}, nil
}

type changeRows struct {
	cols   []string
	values []driver.Value
}

func (r *changeRows) Columns() []string { return r.cols }
func (r *changeRows) Close() error      { return nil }
func (r *changeRows) Next(v []driver.Value) error {
	if r.values == nil {
		return io.EOF
	}
	copy(v, r.values)
	r.values = nil
	return nil
}
func (d *changeDriver) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "count(*)") {
		var n int64
		if strings.Contains(q, "erl_test_") {
			if len(args) != 4 {
				return nil, errors.New("missing filter")
			}
			for j, v := range args {
				if d.journal[j] != v.Value {
					return &changeRows{[]string{"count"}, []driver.Value{int64(0)}}, nil
				}
			}
		}
		if strings.Contains(q, "erl_test_") && d.committed || (!strings.Contains(q, "erl_test_") && d.mode == "conflict") {
			n = 1
		}
		return &changeRows{[]string{"count"}, []driver.Value{n}}, nil
	}
	if strings.Contains(q, "user_profile") && strings.Contains(q, "FOR UPDATE") {
		return &changeRows{[]string{"user_id"}, []driver.Value{changeID}}, nil
	}
	if strings.Contains(q, "auth_signup_completion") {
		return &changeRows{[]string{"email"}, nil}, nil
	}
	return nil, errors.New("unexpected read")
}
func (d *changeDriver) ReadFixture(context.Context, string) (*domain.AuthUser, error) {
	return nil, domain.ErrNotFound
}
func TestLocalFixtureTransaction(t *testing.T) {
	for _, mode := range strings.Fields("seed conflict revoked lost") {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			d := &changeDriver{mode: mode}
			pool := sql.OpenDB(d)
			defer pool.Close()
			db, err := gorm.Open(postgres.New(postgres.Config{Conn: pool, WithoutReturning: true}), &gorm.Config{DisableAutomaticPing: true})
			if err != nil {
				t.Fatal(err)
			}
			pub, grant, _ := ed25519.GenerateKey(nil)
			owner, priv, _ := ed25519.GenerateKey(nil)
			peer, other, _ := ed25519.GenerateKey(nil)
			now := time.Now().Unix()
			g := fixture.Grant{Schema: "fixture.test.v1", IssuedAt: now, ExpiresAt: now + 60, Scope: fixture.Scope{Namespace: "erl-fixture", RunID: strings.Repeat("1", 32), AuthRevision: strings.Repeat("a", 40), UserRevision: strings.Repeat("b", 40), DataSHA256: strings.Repeat("c", 64), Action: "seed", Status: "ACTIVE", FixtureSHA256: "14e78b71c63069a3e97f17bd8b1951137fab84237c0dc25869cf12a4bfac5598"}}
			before, after := "ABSENT", "NEW_USER"

			raw, _ := json.Marshal(g)
			lease := strings.Repeat("3", 64)
			key := fmt.Sprintf("%x", sha256.Sum256(pub))
			i, err := fixture.NewInspector(pub, func(context.Context) (fixture.Observation, error) {
				return fixture.Observation{Scope: g.Scope, Tier: "TEST", Role: "student", Isolated: true, DataReady: !d.mutated || mode != "revoked"}, nil
			}, d)
			if err != nil {
				t.Fatal(err)
			}
			approval := fmt.Sprintf(`{"schema":"fixture.approval.v1","owner":"ms-go-auth","lease_sha256":"%s","grant_key_sha256":"%s","permission":"student.%s","before":"%s","grant":%s}`, lease, key, g.Action, before, raw)
			a, err := i.BindAdmission(owner, func(context.Context) (string, []byte, error) { return lease, ed25519.Sign(priv, []byte(approval)), nil })
			if err != nil {
				t.Fatal(err)
			}
			target, err := BindFixtureTarget(db)
			if err != nil {
				t.Fatal(err)
			}
			file := []byte(`{"password":"synthetic-test-only"}`)
			r := fixture.Reviewed{Target: target.Identity(), Principal: changeID, Variables: strings.Repeat("1", 64), Password: fmt.Sprintf("%x", sha256.Sum256(file)), Operation: "33333333-3333-4333-8333-333333333333", ProofFingerprint: strings.Repeat("4", 64)}
			sign := func(o string, k ed25519.PrivateKey) []byte {
				return ed25519.Sign(k, []byte(fmt.Sprintf(`{"owner":"ms-go-%s","decision":{"schema":"fixture.change.v1","lease_sha256":"%s","grant_key_sha256":"%s","variables_sha256":"%s","password_sha256":"%s","before":"%s","after":"%s","grant":%s}}`, o, lease, key, r.Variables, r.Password, before, after, raw)))
			}
			w, err := a.BindWriter(peer, func(context.Context, string) (fixture.Reviewed, []byte, []byte, error) {
				return r, sign("auth", priv), sign("user", other), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			c, err := w.Prepare(ctx, raw, ed25519.Sign(grant, raw), lease, "student", "student@example.test", file)
			if err != nil {
				t.Fatal(err)
			}
			receipt := ReceiptQuery{c.DecisionID(), lease, changeID, g.Action, target.Identity()}
			read := func(context.Context) (ReceiptQuery, error) { return receipt, nil }
			wrong, _ := BindFixtureTarget(db)
			if wrong.ApplyChecked(ctx, c, func() bool { return true }) == nil || d.marked {
				t.Fatal("foreign target")
			}
			if target.ConfirmFixtureCommit(ctx, read) == nil {
				t.Fatal("missing receipt accepted")
			}
			err = target.ApplyChecked(ctx, c, func() bool { return true })
			if mode == "revoked" || mode == "conflict" {
				if err == nil || !d.rollback || d.committed || !d.marked || mode == "revoked" && !d.mutated {
					t.Fatal("missing rollback", err, d)
				}
				return
			}
			if mode == "lost" {
				cancel()
			}
			fresh, done := context.WithTimeout(context.Background(), time.Minute)
			defer done()
			if (err != nil) != (mode == "lost") || !d.committed || !d.mutated || target.ConfirmFixtureCommit(fresh, read) != nil {
				t.Fatal("commit verification", err, d)
			}
			for _, field := range []string{"decision", "lease", "principal", "action", "drift"} {
				calls := 0
				changed := func(context.Context) (ReceiptQuery, error) {
					calls++
					q := receipt
					switch field {
					case "decision":
						q.Decision = strings.Repeat("b", 64)
					case "lease":
						q.OriginalLease = strings.Repeat("a", 64)
					case "principal":
						q.Principal = "44444444-4444-4444-8444-444444444444"
					case "action":
						if q.Action == "seed" {
							q.Action = "activate"
						} else {
							q.Action = "seed"
						}
					case "drift":
						if calls > 1 {
							q.Target = wrong.Identity()
						}
					}
					return q, nil
				}
				if target.ConfirmFixtureCommit(fresh, changed) == nil {
					t.Fatal("accepted foreign receipt", field)
				}
			}
			if mode != "lost" && target.ApplyChecked(ctx, c, func() bool { return true }) == nil {
				t.Fatal("replay")
			}
		})
	}
}
