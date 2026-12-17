//go:build erl_student_test

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Field order matches Infrastructure's canonical JSON. The digest binds metadata,
// not authority. There is deliberately no command-line or environment switch.
type studentPlan struct {
	Auth      string `json:"auth"`
	Email     string `json:"email"`
	Expires   int64  `json:"expires_at"`
	Gateway   string `json:"gateway"`
	Grant     string `json:"grant_sha256"`
	Key       string `json:"key"`
	Mailpit   string `json:"mailpit"`
	Namespace string `json:"namespace"`
	Network   string `json:"network_id"`
	Project   string `json:"project"`
	Role      string `json:"role"`
	Schema    string `json:"schema"`
	Status    string `json:"status"`
}

var errStudent = errors.New("student TEST binding denied")
var studentProject = regexp.MustCompile(`^erl-[a-z][a-z0-9]*(-[a-z0-9]+)*-[1-9][0-9]{0,11}$`)
var studentDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func studentHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (p studentPlan) valid(pin string) bool {
	raw, err := json.Marshal(p)
	name := "student-" + studentHash([]byte("erl-student.v1\x00" + p.Project))[:24]
	if err != nil || studentHash(raw) != pin || p.Schema != "erl-student.v1" ||
		len(p.Project) > 128 || !studentProject.MatchString(p.Project) ||
		p.Namespace != name || p.Email != name+"@example.test" || p.Role != "student" ||
		p.Key != "student-v1" || p.Status != "NEW_USER" || !studentDigest.MatchString(p.Network) ||
		!studentDigest.MatchString(p.Grant) || p.Expires <= time.Now().Unix() {
		return false
	}
	var subnet netip.Prefix
	seen := map[netip.Addr]bool{}
	for _, host := range []string{p.Gateway, p.Auth, p.Mailpit} {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || seen[ip] || ip.As4()[3] < 2 || ip.As4()[3] == 255 {
			return false
		}
		if subnet.IsValid() && !subnet.Contains(ip) {
			return false
		}
		subnet = netip.PrefixFrom(ip, 24).Masked()
		seen[ip] = true
	}
	return true
}

// The future owner executor must recheck the grant and current network for
// every request. It must separately authorize creation before entering seed.
type studentGuard func(context.Context, studentPlan) error
type studentTransport struct {
	plan  studentPlan
	guard studentGuard
	base  http.RoundTripper
}

func (p studentPlan) allows(r *http.Request) bool {
	u := r.URL
	if u.Scheme != "http" || u.User != nil || u.Host != r.Host || u.Opaque != "" || u.RawPath != "" ||
		u.Fragment != "" || u.ForceQuery || r.Header.Get("Idempotency-Key") != "" {
		return false
	}
	route := u.RequestURI()
	bearer := r.Header.Get("Authorization")
	switch u.Host {
	case p.Auth + ":8081":
		if r.Method != "POST" || bearer != "" {
			return false
		}
		switch route {
		case "/api/v1/auth/code/registration/start", "/api/v1/auth/code/registration/verify",
			"/api/v1/auth/code/registration/complete", "/api/v1/auth/revoke":
			return true
		}
	case p.Gateway + ":8080":
		if r.Method != "GET" || !strings.HasPrefix(bearer, "Bearer ") || len(bearer) <= 7 {
			return false
		}
		const role = "/api/rbac/v1/principal-role/get?user_id="
		return route == "/api/auth/v1/auth/me" || route == "/api/user/v1/users/me" ||
			(strings.HasPrefix(route, role) && uuid.MatchString(strings.TrimPrefix(route, role)))
	case p.Mailpit + ":8025":
		const message = "/api/v1/message/"
		return r.Method == "GET" && bearer == "" && (route == "/api/v1/search?query="+url.QueryEscape("to:"+p.Email)+"&limit=100" ||
			(strings.HasPrefix(route, message) && mailboxIDPattern.MatchString(strings.TrimPrefix(route, message))))
	}
	return false
}

func (s studentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !s.plan.allows(r) || s.guard == nil || s.guard(r.Context(), s.plan) != nil || time.Now().Unix() >= s.plan.Expires {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errStudent
	}
	return s.base.RoundTrip(r)
}

func (p studentPlan) network(ctx context.Context, pin, root string, guard studentGuard) (*seedNetwork, error) {
	if !p.valid(pin) || guard == nil || guard(ctx, p) != nil {
		return nil, errStudent
	}
	client := &http.Client{
		Timeout:       5 * time.Second,
		Transport:     studentTransport{p, guard, &http.Transport{DisableCompression: true, DisableKeepAlives: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &seedNetwork{gateway: TargetBinding{GatewayURL: "http://" + p.Gateway + ":8080", Mode: "disposable", Namespace: p.Namespace},
		auth: "http://" + p.Auth + ":8081", box: mailbox{"http://" + p.Mailpit + ":8025", client}, stateDir: root}, nil
}

func (p studentPlan) seedStudent(ctx context.Context, n *seedNetwork, in io.Reader) (any, error) {
	if n == nil || n.box.client == nil {
		return nil, errStudent
	}
	transport, ok := n.box.client.Transport.(studentTransport)
	if !ok || transport.plan != p {
		return nil, errStudent
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(p.Expires, 0))
	defer cancel()
	return seed(context.WithValue(ctx, seedNetworkKey{}, n), values{"key": p.Key, "role": p.Role, "status": p.Status, "email": p.Email}, in)
}
