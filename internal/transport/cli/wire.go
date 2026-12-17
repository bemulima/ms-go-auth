// Package cli implements this owner's developer command transport.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// HTTPError classifies an unsuccessful response from the owner.
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("owner returned HTTP %d", e.Status) }

type accessTokenContextKey struct{}

// WithAccessToken scopes a bearer credential to one command context.
func WithAccessToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, accessTokenContextKey{}, token)
}

// TargetBinding identifies the authorized local Gateway, mode and namespace.
type TargetBinding struct {
	GatewayURL string `json:"gateway_url"`
	Mode       string `json:"mode"`
	Namespace  string `json:"namespace"`
}

var namespacePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

type ownerTargetKey struct{}

// LoadTarget reads the local Gateway binding from its separately provisioned private file.
func LoadTarget() (TargetBinding, error) {
	return loadBoundTarget("DEVCLI_TARGET_FILE", "DEVCLI_GATEWAY_URL")
}
func loadBoundTarget(fileVariable, urlVariable string) (TargetBinding, error) {
	var target TargetBinding
	path := os.Getenv(fileVariable)
	if !filepath.IsAbs(path) {
		return target, errors.New("DEVCLI_TARGET_FILE must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return target, errors.New("target binding must be a private regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return target, errors.New("target binding owner mismatch")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return target, errors.New("could not open target binding")
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(opened, info) || opened.Mode() != info.Mode() || opened.Size() != info.Size() {
		return target, errors.New("target binding changed")
	}
	dec := json.NewDecoder(io.LimitReader(f, 4097))
	dec.DisallowUnknownFields()
	if dec.Decode(&target) != nil || dec.Decode(new(any)) != io.EOF {
		return target, errors.New("invalid target binding")
	}
	if (target.Mode != "persistent" && target.Mode != "disposable") || target.Mode != os.Getenv("DEVCLI_MODE") ||
		!namespacePattern.MatchString(target.Namespace) || target.Namespace != os.Getenv("DEVCLI_NAMESPACE") ||
		target.GatewayURL == "" || target.GatewayURL != os.Getenv(urlVariable) {
		return target, errors.New("mode, namespace or Gateway does not match the authorized target")
	}
	u, err := url.Parse(target.GatewayURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Port() == "" {
		return target, errors.New("expected an explicit loopback gateway origin with a port")
	}
	port, err := strconv.Atoi(u.Port())
	ip, ipErr := netip.ParseAddr(u.Hostname())
	if err != nil || port < 1 || port > 65535 || (u.Hostname() != "localhost" && (ipErr != nil || !ip.IsLoopback())) {
		return target, errors.New("unauthorized Gateway origin")
	}
	return target, nil
}

// OwnerRequest dispatches one request to the configured local owner route.
func OwnerRequest(ctx context.Context, method, path string, body json.RawMessage, authenticated bool, idempotencyKey ...string) (json.RawMessage, error) {
	var target TargetBinding
	var err error
	network, _ := ctx.Value(seedNetworkKey{}).(*seedNetwork)
	if network != nil {
		target = network.gateway
		switch ctx.Value(ownerTargetKey{}) {
		case "auth":
			target.GatewayURL = network.auth
		case nil:
		default:
			return nil, errors.New("owner unavailable for seed")
		}
	} else {
		switch ctx.Value(ownerTargetKey{}) {
		case "auth":
			target, err = loadBoundTarget("DEVCLI_AUTH_TARGET_FILE", "DEVCLI_AUTH_URL")
		case "admin":
			target, err = loadBoundTarget("DEVCLI_ADMIN_TARGET_FILE", "DEVCLI_ADMIN_URL")
		default:
			target, err = LoadTarget()
		}
	}
	if err != nil {
		return nil, err
	}
	endpoint, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || endpoint.IsAbs() || endpoint.Host != "" ||
		strings.ContainsAny(endpoint.Path, "\\\r\n") {
		return nil, errors.New("invalid owner route")
	}
	for _, part := range strings.Split(endpoint.Path, "/") {
		if part == ".." || part == "." {
			return nil, errors.New("invalid owner path segment")
		}
	}
	if len(body) > 4<<20 || (len(body) > 0 && !json.Valid(body)) {
		return nil, errors.New("invalid owner JSON request")
	}
	req, err := http.NewRequestWithContext(ctx, method, target.GatewayURL+path, strings.NewReader(string(body)))
	if err != nil {
		return nil, errors.New("invalid owner request")
	}
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if authenticated {
		token, ok := ctx.Value(accessTokenContextKey{}).(string)
		if !ok && network == nil {
			token = os.Getenv("DEVCLI_ACCESS_TOKEN")
		}
		if token == "" || strings.ContainsAny(token, " \t\r\n") {
			return nil, errors.New("missing or invalid bearer credential")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if len(idempotencyKey) > 1 {
		return nil, errors.New("multiple idempotency keys")
	}
	if len(idempotencyKey) == 1 && idempotencyKey[0] != "" {
		key := idempotencyKey[0]
		if len(key) > 255 || strings.ContainsAny(key, "\r\n") {
			return nil, errors.New("invalid idempotency key")
		}
		req.Header.Set("Idempotency-Key", key)
	}
	var client *http.Client
	if network != nil {
		client = network.box.client
	} else {
		// Never send a credential through a proxy or follow redirects. Pin localhost
		// to a loopback socket even if the machine's name resolver has been changed.
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if host == "localhost" {
				host = "127.0.0.1"
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !ip.IsLoopback() {
				return nil, errors.New("non-loopback connection")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		}, DisableKeepAlives: true}
		client = &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("owner request interrupted or unavailable; inspect owner before retry")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &HTTPError{Status: resp.StatusCode}
	}
	const max = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(raw) > max {
		return nil, errors.New("incomplete or oversized owner response; inspect owner before retry")
	}
	if len(raw) == 0 {
		return json.RawMessage("null"), nil
	}
	if !json.Valid(raw) {
		return nil, errors.New("owner returned non-JSON response")
	}
	return json.RawMessage(raw), nil
}
