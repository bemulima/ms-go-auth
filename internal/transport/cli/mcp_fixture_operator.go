package cli

import (
	"context"
	"errors"
	"io"

	"github.com/example/auth-service/internal/domain"
	"github.com/example/auth-service/internal/usecase"
)

type mcpFixtureStoreKey struct{}

// WithMCPFixtureStore is wired only by the owner developer CLI composition root.
func WithMCPFixtureStore(ctx context.Context, store domain.MCPFixtureStore) context.Context {
	return context.WithValue(ctx, mcpFixtureStoreKey{}, store)
}

func mcpFixture(disable bool) handler {
	return func(ctx context.Context, v values, in io.Reader) (any, error) {
		target, err := LoadTarget()
		if err != nil || target.Mode != "disposable" || v["input"] != "-" {
			return nil, errors.New("explicit disposable MCP fixture target and stdin required")
		}
		store, ok := ctx.Value(mcpFixtureStoreKey{}).(domain.MCPFixtureStore)
		if !ok || store == nil {
			return nil, usecase.ErrMCPFixtureDenied
		}
		var p domain.MCPFixtureCommand
		if err = input(v, in, &p); err != nil {
			return nil, err
		}
		var subject string
		if !disable {
			subject, err = authIdentity(ctx)
			if err != nil {
				return nil, usecase.ErrMCPFixtureDenied
			}
		}
		return usecase.ApplyMCPFixture(ctx, store, target.Mode, target.Namespace, target.GatewayURL, subject, p, disable)
	}
}
