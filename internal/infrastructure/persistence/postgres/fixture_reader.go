package repo

import (
	"context"
	"database/sql"
	"strings"

	"github.com/example/auth-service/internal/domain"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type fixtureReader struct{ db *gorm.DB }

// NewFixtureReader takes the reviewed owner pool. A nested transaction would
// inherit its parent's isolation and write permissions, so do not accept one.
func NewFixtureReader(db *gorm.DB) (domain.FixtureReader, error) {
	if db == nil || db.Config == nil || db.Error != nil || db.DryRun || db.Statement == nil || db.Dialector == nil || db.Dialector.Name() != "postgres" {
		return nil, domain.ErrFixtureUnavailable
	}
	if pool, ok := db.Statement.ConnPool.(*sql.DB); !ok || pool == nil {
		return nil, domain.ErrFixtureUnavailable
	}
	return &fixtureReader{db: db.Session(&gorm.Session{NewDB: true, Logger: logger.Discard})}, nil
}

func (r *fixtureReader) ReadFixture(ctx context.Context, email string) (*domain.AuthUser, error) {
	if ctx == nil || ctx.Err() != nil || len(email) > 254 || (!strings.HasSuffix(email, ".test") && !strings.HasSuffix(email, ".invalid")) {
		return nil, domain.ErrFixtureUnavailable
	}
	var account *domain.AuthUser
	var result error
	err := r.db.Session(&gorm.Session{NewDB: true, Context: ctx, SkipHooks: true}).Transaction(func(tx *gorm.DB) error {
		// A reservation may precede principal creation. An account lookup
		// alone therefore cannot establish absence.
		var count int64
		q := tx.Model(&domain.SignupCompletion{}).Where(&domain.SignupCompletion{Email: email}).Count(&count)
		if q.Error != nil || q.RowsAffected != 1 || count < 0 {
			return domain.ErrFixtureUnavailable
		}
		// The regular FindByEmail normalizes wrapped storage errors. Only
		// two successful zero counts can admit a new account here.
		if count == 0 {
			var existing int64
			q = tx.Model(&domain.AuthUser{}).Where(&domain.AuthUser{Email: email}).Count(&existing)
			if q.Error != nil || q.RowsAffected != 1 || existing < 0 {
				return domain.ErrFixtureUnavailable
			}
			result = domain.ErrFixtureConflict
			if existing == 0 {
				result = domain.ErrNotFound
			}
			return nil
		}
		if count != 1 {
			result = domain.ErrFixtureConflict
			return nil
		}
		users := &authUserRepo{db: tx}
		u, err := users.FindByEmail(ctx, email)
		if err == domain.ErrNotFound {
			result = domain.ErrFixtureConflict
			return nil
		}
		if err != nil || u == nil || u.ID == "" || u.Email != email {
			return domain.ErrFixtureUnavailable
		}
		op, err := users.FindSignupCompletionByPrincipal(ctx, u.ID)
		if err == domain.ErrNotFound {
			result = domain.ErrFixtureConflict
			return nil
		}
		if err != nil || op == nil {
			return domain.ErrFixtureUnavailable
		}
		if op.State != domain.SignupCompleted || !op.PrincipalCreated || op.OperationID == "" || !exactSignupPrincipal(op, u) {
			result = domain.ErrFixtureConflict
			return nil
		}
		pending, err := users.SignupPrincipalPending(ctx, u.ID)
		if err != nil {
			return domain.ErrFixtureUnavailable
		}
		if pending {
			result = domain.ErrFixtureConflict
			return nil
		}
		account = u
		return nil
	}, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil || ctx.Err() != nil {
		return nil, domain.ErrFixtureUnavailable
	}
	return account, result
}
