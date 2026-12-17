package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// CurrentApproval is supplied by the owner at composition. Read only the
// currently active approval under the independently held TEST lease. It must
// report loss, revocation or uncertainty as an error. No caller-supplied key,
// authorization token or grant fields are inputs to this lookup.
type CurrentApproval func(context.Context) (leaseSHA256 string, signature []byte, err error)

// AdmissionReader checks the exact request and the owner's separate permission
// for this operation. It has no write port. Inspect remains observation-only.
type AdmissionReader struct {
	inspector Inspector
	ownerKey  ed25519.PublicKey
	current   CurrentApproval
}

func (i *Inspector) BindAdmission(ownerKey ed25519.PublicKey, current CurrentApproval) (*AdmissionReader, error) {
	if i == nil || i.now == nil || i.guard == nil || len(i.public) != ed25519.PublicKeySize || current == nil ||
		len(ownerKey) != ed25519.PublicKeySize || bytes.Equal(ownerKey, i.public) {
		return nil, errDenied
	}
	point := [ed25519.PublicKeySize]byte(ownerKey)
	if point == [ed25519.PublicKeySize]byte{} || point == [ed25519.PublicKeySize]byte{1} {
		return nil, errDenied
	}
	return &AdmissionReader{inspector: *i, ownerKey: bytes.Clone(ownerKey), current: current}, nil
}

// Reconstruct the signed bytes locally. In particular a seed targeting ACTIVE
// is never an authorization for a transition on an allocated principal.
func approvalBytes(g Grant, lease string, signer ed25519.PublicKey) ([]byte, error) {
	var permission, before string
	switch g.Action {
	case "seed":
		permission, before = "student.seed", "ABSENT"
	case "reuse":
		permission, before = "student.reuse", g.Status
	case "activate":
		permission, before = "student.activate", "NEW_USER"
	default:
		return nil, errDenied
	}
	return json.Marshal(struct {
		Schema     string `json:"schema"`
		Owner      string `json:"owner"`
		Lease      string `json:"lease_sha256"`
		Signer     string `json:"grant_key_sha256"`
		Permission string `json:"permission"`
		Before     string `json:"before"`
		Grant      Grant  `json:"grant"`
	}{"fixture.approval.v1", "ms-go-auth", lease, fmt.Sprintf("%x", sha256.Sum256(signer)), permission, before, g})
}

// Read matches the Verification owner callback. Lease is the supervisor's
// observed generation, not a value parsed from the request.
func (a *AdmissionReader) Read(ctx context.Context, raw, signature []byte, lease, key, email string, password []byte) (string, error) {
	if a == nil || a.current == nil || ctx == nil || ctx.Err() != nil || !validHex(lease, 64) ||
		len(raw) == 0 || len(raw) > 1024 || len(signature) != ed25519.SignatureSize {
		return string(Unknown), errDenied
	}
	if _, ok := ctx.Deadline(); !ok {
		return string(Unknown), errDenied
	}
	raw, signature = bytes.Clone(raw), bytes.Clone(signature)
	defer clear(raw)
	defer clear(signature)
	i := a.inspector
	var g Grant
	if !ed25519.Verify(i.public, raw, signature) || json.Unmarshal(raw, &g) != nil {
		return string(Unknown), errDenied
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return string(Unknown), errDenied
	}
	expected, err := approvalBytes(g, lease, i.public)
	if err != nil {
		return string(Unknown), errDenied
	}

	// Apply the same checks to every guard call of this one inspection, including
	// the final recheck. Do not mutate the underlying inspector or cache a decision.
	guard := i.guard
	i.guard = func(c context.Context) (Observation, error) {
		obs, err := guard(c)
		if err != nil || c.Err() != nil || obs.Scope != g.Scope || obs.Tier != "TEST" || obs.Role != "student" || !obs.Isolated || !obs.DataReady {
			return Observation{}, errDenied
		}
		held, sig, err := a.current(c)
		if err != nil || c.Err() != nil || held != lease || len(sig) != ed25519.SignatureSize ||
			!ed25519.Verify(a.ownerKey, expected, sig) {
			return Observation{}, errDenied
		}
		return obs, nil
	}
	state, err := i.Inspect(ctx, g, signature, key, email, password)
	return string(state), err
}
