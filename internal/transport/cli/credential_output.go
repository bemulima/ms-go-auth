package cli

import (
	"context"
	"errors"
	"os"
)

type credentialOutputKey struct{}
type credentialOutput struct {
	file      *os.File
	persisted bool
}

// Reserve storage before consuming a single-use grant or rotating a token.
// An existing destination is never truncated, even if the command is retried.
func reserveCredentials(ctx context.Context, v values) (context.Context, *credentialOutput, error) {
	path := v["session-out"]
	if path == "" {
		path = v["grant-out"]
	}
	if path == "" {
		return ctx, nil, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ctx, nil, errors.New("credential destination must be a new file in an existing private directory")
	}
	out := &credentialOutput{file: f}
	return context.WithValue(ctx, credentialOutputKey{}, out), out, nil
}
func persistCredential(ctx context.Context, secret []byte) error {
	out, ok := ctx.Value(credentialOutputKey{}).(*credentialOutput)
	if !ok {
		return errors.New("no reserved credential output")
	}
	if _, err := out.file.Write(secret); err != nil {
		return errors.New("credential output unavailable")
	}
	if err := out.file.Sync(); err != nil {
		return errors.New("failed to persist issued credential")
	}
	out.persisted = true
	return nil
}
func (out *credentialOutput) finish() {
	if !out.persisted {
		expected, err := out.file.Stat()
		actual, statErr := os.Lstat(out.file.Name())
		if err == nil && statErr == nil && os.SameFile(expected, actual) {
			_ = os.Remove(out.file.Name())
		}
	}
	_ = out.file.Close()
}
