package usecase

import (
	"context"
	"reflect"

	"github.com/example/auth-service/internal/domain"
)

// Explicit fixture admission only. This never issues an authorization code,
// a token, a role, or a scope decision. Normal OAuth must verify live RBAC.
func PrepareCAP77Consents(ctx context.Context, store domain.CAP77ConsentFixtureStore, in domain.CAP77ConsentFixture, verifiedStudentID string) (domain.CAP77ConsentFixtureReceipt, error) {
	var zero domain.CAP77ConsentFixtureReceipt
	if store == nil || !in.Valid() || verifiedStudentID != in.StudentID || ctx.Err() != nil {
		return zero, domain.ErrCAP77ConsentFixtureDenied
	}
	out, err := store.PrepareCAP77Consents(ctx, in)
	if err != nil {
		return zero, err
	}
	if out.Schema != "auth.cap77-consent-fixture.v1" || out.RunID != in.RunID ||
		out.StudentID != in.StudentID || out.Resource != in.Resource() ||
		!reflect.DeepEqual(out.Clients, in.Clients()) || (out.Inserted != 0 && out.Inserted != 4) {
		return zero, domain.ErrCAP77ConsentFixtureDenied
	}
	return out, nil
}
