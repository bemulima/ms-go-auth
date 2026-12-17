//go:build erl_student_test

package cli

import (
	"context"
	"encoding/json"
	"io"
	"sync/atomic"
	"time"
)

// StudentAuthority is supplied by the isolated owner. Consume must atomically
// claim the PREPARE_TEST decision for this transport and plan before any HTTP.
// Check revalidates the lease and the attached executor before each request.
type StudentAuthority interface {
	Check(context.Context, string, string) error
	Consume(context.Context, string, string) error
}

// StudentResult contains no credentials. RBAC is queried for the exact Auth ID.
type StudentResult struct {
	UserID         string
	Role           string
	Status         string
	RefreshRevoked bool
}

// StudentOperation is constructed only from the canonical Infrastructure bytes.
// Copies share the same one-use closure.
type StudentOperation func(context.Context, io.Reader) (StudentResult, error)

func PrepareStudent(ctx context.Context, raw []byte, transportPin, planPin, root string, owner StudentAuthority) (StudentOperation, error) {
	return prepareStudent(ctx, raw, transportPin, planPin, root, owner, nil)
}

func prepareStudent(ctx context.Context, raw []byte, transportPin, planPin, root string, owner StudentAuthority, fixture func(*seedNetwork)) (StudentOperation, error) {
	var p studentPlan
	if owner == nil || len(raw) > 4096 || studentHash(raw) != transportPin || !studentDigest.MatchString(planPin) ||
		ctx.Err() != nil || json.Unmarshal(raw, &p) != nil {
		return nil, errStudent
	}
	guard := func(c context.Context, _ studentPlan) error {
		if ctx.Err() != nil || c.Err() != nil || time.Now().Unix() >= p.Expires ||
			owner.Check(c, transportPin, planPin) != nil || ctx.Err() != nil || c.Err() != nil || time.Now().Unix() >= p.Expires {
			return errStudent
		}
		return nil
	}
	n, err := p.network(ctx, transportPin, root, guard)
	if err != nil {
		return nil, errStudent
	}
	if fixture != nil {
		fixture(n)
	}
	var used atomic.Bool
	return func(c context.Context, in io.Reader) (StudentResult, error) {
		c, cancel := context.WithDeadline(c, time.Unix(p.Expires, 0))
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		if !used.CompareAndSwap(false, true) || in == nil || ctx.Err() != nil || c.Err() != nil || time.Now().Unix() >= p.Expires ||
			guard(c, p) != nil || owner.Consume(c, transportPin, planPin) != nil || guard(c, p) != nil {
			return StudentResult{}, errStudent
		}
		value, err := p.seedStudent(c, n, in)
		if err != nil {
			return StudentResult{}, errStudent
		}
		row, ok := value.(map[string]any)
		id, _ := row["user_id"].(string)
		if !ok || !uuid.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" || row["role"] != "student" ||
			row["status"] != "NEW_USER" || row["reused"] != false || guard(c, p) != nil || time.Now().Unix() >= p.Expires {
			return StudentResult{}, errStudent
		}
		return StudentResult{UserID: id, Role: p.Role, Status: p.Status, RefreshRevoked: true}, nil
	}, nil
}
