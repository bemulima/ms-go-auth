//go:build erl_student_test

package erlstudent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"gorm.io/gorm"
)

// AbsenceOwner is configured by the local custodian, never from a socket
// request. Observe and Approval must read independent live owner state.
type AbsenceOwner struct {
	GrantKey, ApprovalKey, Supervisor               ed25519.PublicKey
	Signer                                          ed25519.PrivateKey `json:"-"`
	Report, AuthRevision, UserRevision, Lease, Plan string
	Observe                                         func(context.Context) (Observation, error)
	Approval                                        func(context.Context) (string, []byte, error)
	Resolve                                         func(context.Context) (Decision, error)
	Current                                         func(context.Context, Decision) bool
}

func (o AbsenceOwner) observe(ctx context.Context) (Observation, error) {
	if ctx == nil || ctx.Err() != nil || o.Observe == nil {
		return Observation{}, denied
	}
	v, err := o.Observe(ctx)
	if err != nil || v.Tier != "TEST" || !v.Isolated || !v.DataReady || v.Role != "student" ||
		v.Namespace != "erl-erl-accept-86" || v.Action != "seed" || v.Status != "NEW_USER" || v.PrincipalID != "" ||
		v.AuthRevision != o.AuthRevision || v.UserRevision != o.UserRevision || !validPin(o.Report) || v.DataSHA256 != o.Report ||
		!validPin(o.Plan) || !validPin(o.Lease) || v.RunID != runID("seed", o.Plan, o.Lease) {
		return Observation{}, denied
	}
	return v, nil
}

func (o AbsenceOwner) resolve(ctx context.Context, action string) (Decision, error) {
	if action != "absence" || o.Resolve == nil || o.Current == nil {
		return Decision{}, denied
	}
	if _, err := o.observe(ctx); err != nil {
		return Decision{}, denied
	}
	d, err := o.Resolve(ctx)
	if err != nil || d.Plan != o.Plan || d.Lease != o.Lease || !o.Current(ctx, d) {
		return Decision{}, denied
	}
	return d, nil
}

// ServeAbsence has no activation or post-registration read capability.
func (o AbsenceOwner) ServeAbsence(ctx context.Context, db *gorm.DB, socket *net.UnixListener) error {
	if ctx == nil || db == nil || socket == nil || o.Approval == nil || o.Current == nil || o.Resolve == nil ||
		len(o.Signer) != ed25519.PrivateKeySize || bytes.Equal(o.Supervisor, o.GrantKey) || bytes.Equal(o.Supervisor, o.ApprovalKey) {
		return denied
	}
	end, ok := ctx.Deadline()
	if !ok || time.Until(end) > 300*time.Second {
		return denied
	}
	if _, err := o.observe(ctx); err != nil {
		return denied
	}
	probe, err := Bind(db, o.GrantKey, o.ApprovalKey, o.Signer, o.observe, o.Approval)
	if err != nil {
		return denied
	}
	if len(o.Supervisor) != 32 || !validPin(hex.EncodeToString(o.Supervisor)) || bytes.Equal(o.Supervisor, o.Signer[32:]) {
		return denied
	}
	api := &API{probe: probe, supervisor: bytes.Clone(o.Supervisor), resolve: o.resolve, current: o.Current}
	return api.Serve(ctx, socket)
}

func (AbsenceOwner) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[redacted]")) }
