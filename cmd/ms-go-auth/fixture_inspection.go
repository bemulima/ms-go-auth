package main

import (
	"crypto/ed25519"

	repo "github.com/example/auth-service/internal/infrastructure/persistence/postgres"
	"github.com/example/auth-service/internal/usecase/fixture"
	"gorm.io/gorm"
)

// newFixtureInspector composes a read-only student check for the trusted TEST
// supervisor. It is deliberately absent from server startup and HTTP routing.
func newFixtureInspector(db *gorm.DB, key ed25519.PublicKey, guard fixture.Guard) (*fixture.Inspector, error) {
	reader, err := repo.NewFixtureReader(db)
	if err != nil {
		return nil, err
	}
	return fixture.NewInspector(key, guard, reader)
}
