//go:build erl_student_test

// Package erltest exposes only the isolated Student operation for this tag.
package erltest

import (
	"context"
	"github.com/example/auth-service/internal/transport/cli"
)

type StudentAuthority = cli.StudentAuthority
type StudentOperation = cli.StudentOperation
type StudentResult = cli.StudentResult

// PrepareStudent binds a trusted owner session. No command line or ambient configuration.
func PrepareStudent(ctx context.Context, raw []byte, transportPin, planPin, root string, owner StudentAuthority) (StudentOperation, error) {
	return cli.PrepareStudent(ctx, raw, transportPin, planPin, root, owner)
}
