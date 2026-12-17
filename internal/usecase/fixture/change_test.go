//go:build erl_test_owner

package fixture

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestOwnerChange(t *testing.T) {
	for _, name := range strings.Fields("seed reuse wrong-owner wrong-lease wrong-after lost-approval changed-allocation revoked expired") {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			h := fresh(t)
			i, g, sk, id := h.inspector, h.grant, h.key, testID
			if name == "reuse" {
				g.Action = "reuse"
				g.PrincipalID = id
				h.obs.Scope = g.Scope
			}
			pub, priv, _ := ed25519.GenerateKey(nil)
			peer, other, _ := ed25519.GenerateKey(nil)
			held := strings.Repeat("3", 64)
			msg, _ := approvalBytes(g, held, i.public)
			approval := ed25519.Sign(priv, msg)
			a, e := i.BindAdmission(pub, func(context.Context) (string, []byte, error) { return held, approval, nil })
			if e != nil {
				t.Fatal(e)
			}
			file, _ := json.Marshal(map[string]string{"password": string(h.password)})
			r := Reviewed{Target: &Target{}, Principal: id, Variables: strings.Repeat("1", 64), Password: digest(file), Operation: "33333333-3333-4333-8333-333333333333", ProofFingerprint: strings.Repeat("4", 64)}
			d := decision{"fixture.change.v1", held, digest(i.public), r.Variables, r.Password, "ABSENT", "NEW_USER", g}

			if name == "wrong-lease" {
				d.Lease = strings.Repeat("5", 64)
			}
			if name == "wrong-after" {
				d.After = "ACTIVE"
			}
			auth := ed25519.Sign(priv, d.message("ms-go-auth"))
			user := ed25519.Sign(other, d.message("ms-go-user"))
			if name == "wrong-owner" {
				auth, user = user, auth
			}
			raw, _ := json.Marshal(g)
			decisions := func(_ context.Context, decisionID string) (Reviewed, []byte, []byte, error) {
				if decisionID != digest(raw) {
					t.Fatal("decision drift")
				}
				return r, auth, user, nil
			}
			if _, e = a.BindWriter(pub, decisions); e == nil {
				t.Fatal("accepted shared key")
			}
			w, e := a.BindWriter(peer, decisions)
			if e != nil {
				t.Fatal(e)
			}
			c, e := w.Prepare(ctx, raw, ed25519.Sign(sk, raw), held, "student", "student@example.test", file)
			if name == "reuse" || strings.HasPrefix(name, "wrong-") {
				if e == nil || c.Current(ctx) {
					t.Fatal("unexpected permission")
				}
				return
			}
			if e != nil || !c.Current(ctx) || c.DecisionID() != digest(raw) || c.Allocation() != r {
				t.Fatal("valid change denied", e)
			}
			if _, err := c.Credential([]byte(`{"password":"different"}`)); err == nil {
				t.Fatal("unreviewed credential")
			}
			switch name {
			case "lost-approval":
				approval = nil
			case "changed-allocation":
				r.Principal = ""
			case "revoked":
				auth = nil
			case "expired":
				iNow := func() time.Time { return time.Unix(g.ExpiresAt, 0) }
				a.inspector.now = iNow
			default:
				cancel()
			}
			if c.Current(ctx) {
				t.Fatal("accepted stale decision")
			}
		})
	}
}
