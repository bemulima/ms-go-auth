package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"testing"

	"github.com/example/auth-service/internal/usecase/fixture"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestFixtureInspectorCompositionIsInert(t *testing.T) {
	f := &compositionSQL{}
	pool := sql.OpenDB(compositionConnector{fixture: f})
	defer func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	}()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}), &gorm.Config{DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	guard := func(context.Context) (fixture.Observation, error) {
		t.Fatal("unexpected guard call")
		return fixture.Observation{}, nil
	}
	if _, err := newFixtureInspector(nil, key, guard); err == nil {
		t.Fatal("missing owner pool")
	}
	if _, err := newFixtureInspector(db, nil, guard); err == nil {
		t.Fatal("missing owner key")
	}
	if _, err := newFixtureInspector(db, key, nil); err == nil {
		t.Fatal("missing guard")
	}
	if check, err := newFixtureInspector(db, key, guard); err != nil || check == nil || f.connects != 0 || f.queries != 0 {
		t.Fatal("composition must not observe or change state")
	}
}
