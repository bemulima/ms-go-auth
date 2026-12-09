package usecase

import (
	"context"
	"testing"

	"github.com/example/auth-service/internal/domain"
)

type cap77FixtureStore struct{ calls int }

func (s *cap77FixtureStore) PrepareCAP77Consents(_ context.Context, in domain.CAP77ConsentFixture) (domain.CAP77ConsentFixtureReceipt, error) {
	s.calls++
	return domain.CAP77ConsentFixtureReceipt{Schema: "auth.cap77-consent-fixture.v1", RunID: in.RunID, StudentID: in.StudentID, Resource: in.Resource(), Clients: in.Clients(), Inserted: 4}, nil
}

func TestCAP77ConsentFixtureBoundSubjectAndExactScopes(t *testing.T) {
	in := domain.CAP77ConsentFixture{RunID: "cap77test", StudentID: "11111111-1111-4111-8111-111111111111", DBUser: "fixture_auth"}
	s := &cap77FixtureStore{}
	if _, err := PrepareCAP77Consents(context.Background(), s, in, "22222222-2222-4222-8222-222222222222"); err == nil || s.calls != 0 {
		t.Fatal("foreign session reached store")
	}
	out, err := PrepareCAP77Consents(context.Background(), s, in, in.StudentID)
	if err != nil || s.calls != 1 || out.Inserted != 4 || len(out.Clients) != 4 {
		t.Fatalf("receipt %+v %v", out, err)
	}
	want := map[string]string{"read": "help:read", "search": "help:search", "both": "help:read", "none": "courses:read"}
	for _, c := range out.Clients {
		if c.Scopes[0] != want[c.Name] || (c.Name == "both" && (len(c.Scopes) != 2 || c.Scopes[1] != "help:search")) {
			t.Fatal("scope fixture widened")
		}
	}
}
