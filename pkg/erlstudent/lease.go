//go:build erl_student_test

package erlstudent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// LeaseScope field order matches canonical ASCII JSON in Infrastructure.
type LeaseScope struct {
	Epic   string `json:"epic_id"`
	End    int64  `json:"expires_at"`
	Start  int64  `json:"issued_at"`
	Lease  string `json:"lease_sha256"`
	Mode   string `json:"mode"`
	Plan   string `json:"plan_sha256"`
	Schema string `json:"schema"`
	Trust  string `json:"trust_sha256"`
}

// Attest accepts only the custodian's independent current-scope source.
// It is deliberately unavailable through Handle and ServeOne.
func (a *API) Attest(ctx context.Context, current func(context.Context) (LeaseScope, error)) (LeaseScope, string, error) {
	if ctx == nil || ctx.Err() != nil || current == nil || a == nil || a.probe == nil {
		return LeaseScope{}, "", denied
	}
	s, err := current(ctx)
	if err != nil || s.Epic != "ERL-ACCEPT-86" || s.Schema != "erl-student-lease.v1" ||
		!validPin(s.Lease) || !validPin(s.Plan) || !validPin(s.Trust) ||
		(s.Mode != "seed" && s.Mode != "reuse" && s.Mode != "activate" && s.Mode != "reconcile") ||
		s.Start <= 0 || s.Start > time.Now().Unix() || s.End <= time.Now().Unix() || s.End-s.Start > 300 {
		return LeaseScope{}, "", denied
	}
	raw, err := json.Marshal(s)
	if err != nil || ctx.Err() != nil {
		return LeaseScope{}, "", denied
	}
	msg := fmt.Sprintf("erl-student-lease.v1\nauth\n%x", sha256.Sum256(raw))
	return s, hex.EncodeToString(ed25519.Sign(a.probe.signer, []byte(msg))), nil
}

// Serve accepts only an already bound private Unix listener from the TEST
// owner. Each operation has its own connection and authorization check.
func (a *API) Serve(ctx context.Context, listener *net.UnixListener) error {
	if a == nil || listener == nil || ctx == nil {
		return denied
	}
	end, ok := ctx.Deadline()
	if !ok || listener.SetDeadline(end) != nil {
		return denied
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for ctx.Err() == nil {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() && !time.Now().Before(end) {
				return context.DeadlineExceeded
			}
			return denied
		}
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = a.ServeOne(call, conn)
		cancel()
		if err != nil {
			return denied
		}
	}
	return ctx.Err()
}
