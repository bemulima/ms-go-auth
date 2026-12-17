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
	"io"
	"strings"
	"testing"
	"time"

	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase/fixture"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Exercise the actual owner adapter and repository methods without a server.
type fixtureDriver struct {
	account, pending, outage, commitFailure, changed bool
	state                                            string
	count                                            int64
	opts                                             driver.TxOptions
	reads                                            int
	committed                                        bool
}

const fixtureMail = "student@example.test"
const fixtureID = "11111111-1111-4111-8111-111111111111"

func (f *fixtureDriver) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (f *fixtureDriver) Driver() driver.Driver                        { return f }
func (f *fixtureDriver) Open(string) (driver.Conn, error)             { return f, nil }
func (f *fixtureDriver) Close() error                                 { return nil }
func (f *fixtureDriver) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}
func (f *fixtureDriver) Begin() (driver.Tx, error) {
	return nil, errors.New("missing transaction options")
}
func (f *fixtureDriver) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	f.opts = opts
	return f, nil
}
func (f *fixtureDriver) Commit() error {
	if f.commitFailure {
		return errors.New("private commit failure")
	}
	f.committed = true
	return nil
}
func (f *fixtureDriver) Rollback() error { return nil }

type fixtureRows struct {
	columns []string
	row     []driver.Value
}

func (r *fixtureRows) Columns() []string { return r.columns }
func (r *fixtureRows) Close() error      { return nil }
func (r *fixtureRows) Next(values []driver.Value) error {
	if r.row == nil {
		return io.EOF
	}
	copy(values, r.row)
	r.row = nil
	return nil
}

func (f *fixtureDriver) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if !strings.HasPrefix(q, "SELECT ") || strings.Contains(q, fixtureMail) || !f.opts.ReadOnly || strings.Contains(q, "stale_filter") {
		return nil, errors.New("unexpected statement")
	}
	f.reads++
	if f.outage && f.reads == 2 {
		return nil, errors.Join(gorm.ErrRecordNotFound, errors.New("private driver details"))
	}
	switch {
	case strings.Contains(q, "to_regclass"):
		return &fixtureRows{[]string{"exists"}, []driver.Value{false}}, nil
	case len(args) == 0:
		return nil, errors.New("missing identity binding")
	case strings.Contains(q, "count(*)") && strings.Contains(q, "auth_user") && args[0].Value == fixtureMail:
		var existing int64
		if f.account {
			existing = 1
		}
		return &fixtureRows{[]string{"count"}, []driver.Value{existing}}, nil
	case strings.Contains(q, "count(*)") && args[0].Value == fixtureMail:
		return &fixtureRows{[]string{"count"}, []driver.Value{f.count}}, nil
	case strings.Contains(q, "auth_user") && args[0].Value == fixtureMail:
		row := &fixtureRows{columns: []string{"id", "email", "email_verified", "password_hash"}}
		if f.account {
			row.row = []driver.Value{fixtureID, fixtureMail, true, "synthetic-owner-verifier"}
		}
		return row, nil
	case strings.Contains(q, "count(*)") && args[0].Value == fixtureID:
		var count int64
		if f.pending {
			count = 1
		}
		return &fixtureRows{[]string{"count"}, []driver.Value{count}}, nil
	case strings.Contains(q, "auth_signup_completion") && args[0].Value == fixtureID:
		stored := "synthetic-owner-verifier"
		if f.changed {
			stored = "other-owner-verifier"
		}
		return &fixtureRows{[]string{"operation_id", "principal_id", "email", "state", "principal_created", "password_hash"},
			[]driver.Value{"21111111-1111-4111-8111-111111111111", fixtureID, fixtureMail, f.state, true, stored}}, nil
	}
	return nil, errors.New("unexpected query")
}

func TestFixtureReader(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    *fixtureDriver
		want error
	}{
		{"absence", &fixtureDriver{}, domain.ErrNotFound},
		{"reservation", &fixtureDriver{count: 1}, domain.ErrFixtureConflict},
		{"outage", &fixtureDriver{outage: true}, domain.ErrFixtureUnavailable},
		{"lost_commit", &fixtureDriver{commitFailure: true}, domain.ErrFixtureUnavailable},
		{"orphan", &fixtureDriver{account: true}, domain.ErrFixtureConflict},
		{"many", &fixtureDriver{account: true, count: 2}, domain.ErrFixtureConflict},
		{"incomplete", &fixtureDriver{account: true, count: 1, state: domain.SignupVerified}, domain.ErrFixtureConflict},
		{"pending", &fixtureDriver{account: true, count: 1, state: domain.SignupCompleted, pending: true}, domain.ErrFixtureConflict},
		{"changed_credential", &fixtureDriver{account: true, count: 1, state: domain.SignupCompleted, changed: true}, domain.ErrFixtureConflict},
		{"exact", &fixtureDriver{account: true, count: 1, state: domain.SignupCompleted}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := sql.OpenDB(tc.f)
			defer func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			}()
			gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: db}), &gorm.Config{DisableAutomaticPing: true})
			if err != nil {
				t.Fatal(err)
			}
			reader, err := NewFixtureReader(gdb.Where("stale_filter = ?", false))
			if err != nil {
				t.Fatal(err)
			}
			account, err := reader.ReadFixture(context.Background(), fixtureMail)
			if !tc.f.opts.ReadOnly || tc.f.opts.Isolation != driver.IsolationLevel(sql.LevelRepeatableRead) {
				t.Fatal("missing snapshot isolation")
			}
			if err != tc.want || (account != nil) != (err == nil) {
				t.Fatalf("result %v, want %v after %d queries", err, tc.want, tc.f.reads)
			}
			if err == nil && (account.ID != fixtureID || account.Email != fixtureMail || !tc.f.committed) {
				t.Fatal("incorrect principal snapshot")
			}
			tx := gdb.Begin()
			defer tx.Rollback()
			if _, err := NewFixtureReader(tx); err == nil {
				t.Fatal("nested transaction accepted")
			}
		})
	}
}

func TestSignedAdmissionUsesReadOnlySnapshot(t *testing.T) {
	f := &fixtureDriver{}
	db := sql.OpenDB(f)
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	conn, err := gorm.Open(postgres.New(postgres.Config{Conn: db}), &gorm.Config{DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewFixtureReader(conn)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	now := time.Now().Unix()
	g := fixture.Grant{Schema: "fixture.test.v1", IssuedAt: now, ExpiresAt: now + 60, Scope: fixture.Scope{
		Namespace: "erl-fixture", RunID: strings.Repeat("1", 32), AuthRevision: strings.Repeat("a", 40), UserRevision: strings.Repeat("b", 40),
		DataSHA256: strings.Repeat("c", 64), Action: "seed", Status: "ACTIVE", FixtureSHA256: "14e78b71c63069a3e97f17bd8b1951137fab84237c0dc25869cf12a4bfac5598"}}
	obs := fixture.Observation{Scope: g.Scope, Tier: "TEST", Role: "student", Isolated: true, DataReady: true}
	inspector, err := fixture.NewInspector(pub, func(context.Context) (fixture.Observation, error) { return obs, nil }, reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	authority, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(signer)
	lease := strings.Repeat("3", 64)
	// Render the owner decision independently of the inspector's encoder.
	message := fmt.Sprintf(`{"schema":"fixture.approval.v1","owner":"ms-go-auth","lease_sha256":"%s","grant_key_sha256":"%x","permission":"student.seed","before":"ABSENT","grant":%s}`, lease, sha256.Sum256(pub), raw)
	approval := ed25519.Sign(signer, []byte(message))
	defer clear(approval)
	reads := 0
	admission, err := inspector.BindAdmission(authority, func(context.Context) (string, []byte, error) { reads++; return lease, approval, nil })
	if err != nil {
		t.Fatal(err)
	}
	state, err := admission.Read(ctx, raw, ed25519.Sign(priv, raw), lease, "student", fixtureMail, []byte("synthetic-test-only"))

	if err != nil || state != "ABSENT" || reads != 2 || f.reads != 2 || !f.committed || !f.opts.ReadOnly || f.opts.Isolation != driver.IsolationLevel(sql.LevelRepeatableRead) {
		t.Fatal("missing verified read-only snapshot")
	}
	f.commitFailure = true
	if state, err = admission.Read(ctx, raw, ed25519.Sign(priv, raw), lease, "student", fixtureMail, []byte("synthetic-test-only")); err == nil || state != "UNKNOWN" {
		t.Fatal("lost commit reported as absence")
	}
}
