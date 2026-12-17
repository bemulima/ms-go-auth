package domain

import (
	"context"
	"errors"
)

var (
	ErrFixtureConflict    = errors.New("incompatible fixture registration")
	ErrFixtureUnavailable = errors.New("fixture snapshot unavailable")
)

// FixtureReader reports ErrNotFound only when both account and signup
// reservation are absent in one snapshot. A returned account must belong
// to exactly one completed signup and have no pending activation.
type FixtureReader interface {
	ReadFixture(ctx context.Context, email string) (*AuthUser, error)
}
