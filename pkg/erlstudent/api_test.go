//go:build erl_student_test

package erlstudent

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBoundRequest(t *testing.T) {
	pub, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := Request{Action: "read", Challenge: strings.Repeat("a", 64),
		Lease: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64)}
	msg := fmt.Sprintf("erl-student-request.v1\nauth\nread\n%s\n%s\n%s\n", q.Challenge, q.Lease, q.Plan)
	q.Signature = hex.EncodeToString(ed25519.Sign(secret, []byte(msg)))
	calls := 0
	api := API{probe: &Probe{}, supervisor: pub, resolve: func(context.Context, string) (Decision, error) {
		calls++
		return Decision{}, denied
	}}
	if _, err := api.Handle(ctx, q); err == nil || calls != 1 {
		t.Fatal("expected a signed request and no active owner decision")
	}
	before := runID("reuse", q.Plan, q.Lease)
	q.Plan = strings.Repeat("d", 64)
	if _, err := api.Handle(ctx, q); err == nil || calls != 1 ||
		before == runID("reuse", q.Plan, q.Lease) || before == runID("activate", q.Plan, q.Lease) {
		t.Fatal("request binding changed")
	}
	if scenarioEmail("erl-erl-accept-86") != "student-49587f38b08e2414805c7552@example.test" {
		t.Fatal("scenario mismatch")
	}
}
