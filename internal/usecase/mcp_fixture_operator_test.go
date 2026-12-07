package usecase

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/example/auth-service/internal/domain"
)

type fixtureStoreFunc func(context.Context, string, domain.MCPFixtureCommand, bool) (domain.MCPFixtureReceipt, error)

func (f fixtureStoreFunc) ApplyMCPFixture(ctx context.Context, ns string, p domain.MCPFixtureCommand, disable bool) (domain.MCPFixtureReceipt, error) {
	return f(ctx, ns, p, disable)
}

const fixtureGateway = "https://127.0.0.1:8443"
const fixtureStudent = "11111111-1111-4111-8111-111111111111"
const fixtureConsent = "22222222-2222-4222-8222-222222222222"

func fixtureCommand() domain.MCPFixtureCommand {
	return domain.MCPFixtureCommand{ClientID: "verification-run-" + fixtureConsent, ConsentID: fixtureConsent, StudentID: fixtureStudent, Email: "learner-" + fixtureStudent + "@verification.invalid", Resource: fixtureGateway + "/mcp", RedirectURI: fixtureGateway + "/mcp/callback"}
}
func fixtureReceipt(p domain.MCPFixtureCommand, disable bool) domain.MCPFixtureReceipt {
	status := "prepared"
	if disable {
		status = "disabled"
	}
	return domain.MCPFixtureReceipt{ClientID: p.ClientID, ConsentID: p.ConsentID, StudentID: p.StudentID, Resource: p.Resource, Status: status, ExpiresAt: time.Now().UTC().Add(time.Minute)}
}
func TestMCPFixtureExactPreparationAndCleanup(t *testing.T) {
	for _, disable := range []bool{false, true} {
		p := fixtureCommand()
		calls := 0
		store := fixtureStoreFunc(func(_ context.Context, ns string, in domain.MCPFixtureCommand, d bool) (domain.MCPFixtureReceipt, error) {
			calls++
			if ns != "run" || in != p || d != disable {
				t.Fatal("wrong owner intent")
			}
			return fixtureReceipt(in, d), nil
		})
		subject := fixtureStudent
		if disable {
			subject = ""
		}
		if _, err := ApplyMCPFixture(context.Background(), store, "disposable", "run", fixtureGateway, subject, p, disable); err != nil || calls != 1 {
			t.Fatalf("valid operation: %v %d", err, calls)
		}
	}
}
func TestMCPFixtureRejectsWrongIdentityResourceAndNamespace(t *testing.T) {
	store := fixtureStoreFunc(func(context.Context, string, domain.MCPFixtureCommand, bool) (domain.MCPFixtureReceipt, error) {
		t.Fatal("invalid input reached store")
		return domain.MCPFixtureReceipt{}, nil
	})
	for _, change := range []func(*domain.MCPFixtureCommand){func(p *domain.MCPFixtureCommand) { p.StudentID = fixtureConsent }, func(p *domain.MCPFixtureCommand) { p.ConsentID = fixtureStudent }, func(p *domain.MCPFixtureCommand) { p.Email = "real@example.com" }, func(p *domain.MCPFixtureCommand) { p.ClientID = "production-client" }, func(p *domain.MCPFixtureCommand) { p.Resource = "https://other.invalid/mcp" }, func(p *domain.MCPFixtureCommand) { p.RedirectURI = "https://example.com/callback" }} {
		p := fixtureCommand()
		change(&p)
		if _, err := ApplyMCPFixture(context.Background(), store, "disposable", "run", fixtureGateway, fixtureStudent, p, false); err == nil {
			t.Fatal("accepted foreign fixture")
		}
	}
	for _, v := range [][3]string{{"persistent", "run", fixtureGateway}, {"disposable", "other", fixtureGateway}, {"disposable", "run", "http://127.0.0.1:8443"}, {"disposable", "run", "https://example.com:8443"}} {
		if _, err := ApplyMCPFixture(context.Background(), store, v[0], v[1], v[2], fixtureStudent, fixtureCommand(), false); err == nil {
			t.Fatal("accepted foreign target")
		}
	}
}
func TestMCPFixtureSeparateAudienceAndFailedReceipt(t *testing.T) {
	p := fixtureCommand()
	p.Resource = "https://verification-run.invalid/mcp"
	good := fixtureStoreFunc(func(_ context.Context, _ string, in domain.MCPFixtureCommand, d bool) (domain.MCPFixtureReceipt, error) {
		return fixtureReceipt(in, d), nil
	})
	if _, err := ApplyMCPFixture(context.Background(), good, "disposable", "run", fixtureGateway, fixtureStudent, p, false); err != nil {
		t.Fatal(err)
	}
	for _, store := range []fixtureStoreFunc{func(context.Context, string, domain.MCPFixtureCommand, bool) (domain.MCPFixtureReceipt, error) {
		return domain.MCPFixtureReceipt{}, errors.New("private store failure")
	}, func(_ context.Context, _ string, in domain.MCPFixtureCommand, d bool) (domain.MCPFixtureReceipt, error) {
		r := fixtureReceipt(in, d)
		r.StudentID = fixtureConsent
		return r, nil
	}} {
		if _, err := ApplyMCPFixture(context.Background(), store, "disposable", "run", fixtureGateway, fixtureStudent, p, false); !errors.Is(err, ErrMCPFixtureDenied) {
			t.Fatal("unconfirmed receipt")
		}
	}
}
