//go:build erl_student_test

package erlstudent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/example/auth-service/internal/usecase/fixture"
)

// Decision comes only from the local owner under its live lease. It must
// never be populated by decoding a request from the supervisor.
type Decision struct {
	Lease, Plan, Email string
	Grant, Signature   []byte
	Password           []byte
}

func (Decision) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[redacted]")) }

type Request struct {
	Action    string `json:"action"`
	Challenge string `json:"challenge"`
	Lease     string `json:"lease_sha256"`
	Plan      string `json:"plan_sha256"`
	Principal string `json:"principal"`
	Signature string `json:"signature"`
}

type Reply struct {
	Principal string `json:"principal"`
	Status    string `json:"status"`
	Proof     string `json:"proof"`
}

type API struct {
	probe      *Probe
	supervisor ed25519.PublicKey
	resolve    func(context.Context, string) (Decision, error)
	current    func(context.Context, Decision) bool
	student    func(context.Context, string) bool
	revoked    func(context.Context, string) bool
}

func scenarioEmail(project string) string {
	suffix := sha256.Sum256([]byte("erl-student.v1\x00" + project))
	return fmt.Sprintf("student-%x@example.test", suffix[:12])
}

func runID(action, plan, lease string) string {
	raw, _ := json.Marshal([]string{"erl-student-" + action + ".v1", plan, lease})
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:16])
}

func validPin(v string) bool {
	b, err := hex.DecodeString(v)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == v && !bytes.Equal(b, make([]byte, 32))
}

// Open binds owner-only sources at composition time. No HTTP or NATS routes.
func Open(probe *Probe, supervisor ed25519.PublicKey,
	resolve func(context.Context, string) (Decision, error), current func(context.Context, Decision) bool,
	student func(context.Context, string) bool, revoked func(context.Context, string) bool) (*API, error) {
	if probe == nil || probe.reader == nil || len(probe.signer) != ed25519.PrivateKeySize || len(supervisor) != 32 || !validPin(hex.EncodeToString(supervisor)) ||
		bytes.Equal(supervisor, probe.signer[32:]) || resolve == nil || current == nil || student == nil || revoked == nil {
		return nil, denied
	}
	return &API{probe, bytes.Clone(supervisor), resolve, current, student, revoked}, nil
}

func (a *API) Handle(ctx context.Context, q Request) (Reply, error) {
	if ctx == nil || ctx.Err() != nil || a == nil || a.probe == nil || !validPin(q.Plan) || !validPin(q.Lease) ||
		!validPin(q.Challenge) || (q.Action != "absence" && q.Action != "read") {
		return Reply{}, denied
	}
	if _, ok := ctx.Deadline(); !ok {
		return Reply{}, denied
	}
	msg := fmt.Sprintf("erl-student-request.v1\nauth\n%s\n%s\n%s\n%s\n%s", q.Action, q.Challenge, q.Lease, q.Plan, q.Principal)
	sig, err := hex.DecodeString(q.Signature)
	if err != nil || !ed25519.Verify(a.supervisor, []byte(msg), sig) {
		return Reply{}, denied
	}
	d, err := a.resolve(ctx, q.Action)
	if err != nil || d.Plan != q.Plan || d.Lease != q.Lease || len(d.Grant) > 1024 {
		return Reply{}, denied
	}
	d.Grant, d.Signature = bytes.Clone(d.Grant), bytes.Clone(d.Signature)
	d.Password = bytes.Clone(d.Password)
	defer clear(d.Password)
	var g fixture.Grant
	if json.Unmarshal(d.Grant, &g) != nil || g.Namespace != "erl-erl-accept-86" ||
		d.Email != scenarioEmail(g.Namespace) || g.RunID != runID(g.Action, q.Plan, q.Lease) {
		return Reply{}, denied
	}
	live := func() bool {
		return ctx.Err() == nil && a.current(ctx, d) && time.Now().Unix() < g.ExpiresAt
	}
	if !live() {
		return Reply{}, denied
	}
	if (q.Action == "activate" && q.Principal != g.PrincipalID) || (q.Action != "activate" && q.Principal != "") {
		return Reply{}, denied
	}
	if q.Action == "absence" {
		proof, err := a.probe.Check(ctx, q.Challenge, d.Lease, d.Grant, d.Signature, d.Email, d.Password)
		if err != nil || !live() {
			return Reply{}, denied
		}
		return Reply{"", "ABSENT", proof}, nil
	}
	if (q.Action == "read" && g.Action != "reuse") || (q.Action == "activate" && g.Action != "activate") {
		return Reply{}, denied
	}
	state, err := a.probe.reader.Read(ctx, d.Grant, d.Signature, d.Lease, "student-v1", d.Email, d.Password)
	id := g.PrincipalID
	if err != nil || state != "PRESENT" || !a.student(ctx, id) || !live() {
		return Reply{}, denied
	}
	if !a.revoked(ctx, id) || !live() {
		return Reply{}, denied
	}
	body := fmt.Sprintf("erl-student-result.v1\nauth\n%s\n%s\n%s\n%s\n%s\n%s", q.Action, q.Challenge, q.Lease, q.Plan, id, g.Status)
	return Reply{id, g.Status, hex.EncodeToString(ed25519.Sign(a.probe.signer, []byte(body)))}, nil
}

// ServeOne handles one bounded request on a private owner connection.
func (a *API) ServeOne(ctx context.Context, c net.Conn) error {
	defer c.Close()
	end, ok := ctx.Deadline()
	if !ok || c.SetDeadline(end) != nil {
		return denied
	}
	raw, err := io.ReadAll(io.LimitReader(c, 2049))
	var q Request
	if err != nil || len(raw) > 2048 || json.Unmarshal(raw, &q) != nil {
		return denied
	}
	wire, err := json.Marshal(q)
	if err != nil || !bytes.Equal(wire, raw) {
		return denied
	}
	out, err := a.Handle(ctx, q)
	if err != nil {
		return denied
	}
	return json.NewEncoder(c).Encode(out)
}
