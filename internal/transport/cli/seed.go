package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var errSeedConflict = errors.New("seed conflict")

type seedState struct {
	Email            string    `json:"email"`
	Status           string    `json:"status"`
	PasswordVerifier []byte    `json:"password_verifier"`
	StartedAt        time.Time `json:"started_at"`
	Stage            string    `json:"stage"`
	Principal        string    `json:"principal,omitempty"`
	Previous         []string  `json:"previous_messages,omitempty"`
}

// Only the TEST build supplies a scoped network. Normal commands use local bindings.
type seedNetwork struct {
	gateway  TargetBinding
	auth     string
	box      mailbox
	stateDir string
}
type seedNetworkKey struct{}

func seed(ctx context.Context, v values, in io.Reader) (any, error) {
	network, _ := ctx.Value(seedNetworkKey{}).(*seedNetwork)
	var target TargetBinding
	var err error
	if network == nil {
		target, err = LoadTarget()
	} else {
		if v["status"] != "NEW_USER" || v["session-out"] != "" || v["input"] != "" {
			return nil, errSeedConflict
		}
		target = network.gateway
	}
	if err != nil {
		return nil, err
	}
	desired := strings.ToUpper(v["status"])
	if v["role"] != "student" || (desired != "ACTIVE" && desired != "NEW_USER") {
		return nil, errors.New("signup provisions active students only; other roles require separate approved grants")
	}
	e, err := email(v)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(e, ".test") && !strings.HasSuffix(e, ".invalid") {
		return nil, errors.New("user seed requires a reserved test email domain")
	}
	if !namespacePattern.MatchString(v["key"]) {
		return nil, errors.New("invalid seed key")
	}
	password, err := credentials(v, in)
	if err != nil {
		return nil, err
	}
	root := os.Getenv("DEVCLI_STATE_DIR")
	if network != nil {
		root = network.stateDir
	}
	st, err := os.Lstat(root)
	if !filepath.IsAbs(root) || err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("DEVCLI_STATE_DIR must be an existing private absolute directory")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() {
		return nil, errors.New("seed state ownership mismatch")
	}
	origin := target.GatewayURL
	if network != nil {
		origin = target.Namespace
	} // Stable across IP reassignment.
	digest := sha256.Sum256([]byte(origin + "\x00" + target.Mode + "\x00" + target.Namespace + "\x00" + v["key"]))
	opID := hex.EncodeToString(digest[:])
	path := filepath.Join(root, opID+".json")
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errors.New("unable to open seed lock")
	}
	defer func() { _ = lock.Close() }()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errors.New("another seed is in progress for this key")
	}
	var state seedState
	b, err := os.ReadFile(path)
	existing := err == nil
	if existing && network != nil {
		return nil, errSeedConflict
	}
	if existing {
		if json.Unmarshal(b, &state) != nil {
			return nil, errors.New("corrupt seed checkpoint")
		}
		if state.Email != e || state.Status != desired {
			return nil, fmt.Errorf("%w: seed key conflicts with existing inputs or state", errSeedConflict)
		}
		if proofErr := bcrypt.CompareHashAndPassword(state.PasswordVerifier, []byte(password)); proofErr != nil {
			if !errors.Is(proofErr, bcrypt.ErrMismatchedHashAndPassword) {
				return nil, errors.New("invalid seed credential verifier")
			}
			return nil, fmt.Errorf("%w: seed credential conflicts with the original request", errSeedConflict)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("unable to read seed state")
	}
	write := func(stage string) error {
		state.Stage = stage
		f, err := os.CreateTemp(root, ".seed-")
		if err != nil {
			return errors.New("unable to save seed checkpoint")
		}
		defer func() { _ = os.Remove(f.Name()) }()
		if err = json.NewEncoder(f).Encode(state); err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil || os.Rename(f.Name(), path) != nil {
			return errors.New("unable to commit seed checkpoint")
		}
		d, err := os.Open(root)
		if err != nil {
			return errors.New("unable to sync seed checkpoint")
		}
		defer func() { _ = d.Close() }()
		return d.Sync()
	}
	var tokens session
	if existing && (state.Stage == "completed" || state.Stage == "completing") {
		raw, err := post(ctx, "/signin", map[string]string{"email": e, "password": password})
		if err != nil {
			return nil, fmt.Errorf("cannot reconcile %s seed with Auth: %w", state.Stage, err)
		}
		tokens, err = readSession(raw)
		if err != nil {
			return nil, err
		}
	} else {
		var box mailbox
		if network != nil {
			box = network.box
		} else {
			box, err = openMailbox()
			if err != nil {
				return nil, err
			}
			if !existing {
				if _, err = loadBoundTarget("DEVCLI_AUTH_TARGET_FILE", "DEVCLI_AUTH_URL"); err != nil {
					return nil, err
				}
			}
		}
		if !existing {
			if desired == "ACTIVE" {
				if _, err = loadBoundTarget("DEVCLI_ADMIN_TARGET_FILE", "DEVCLI_ADMIN_URL"); err != nil {
					return nil, err
				}
				if os.Getenv("DEVCLI_ADMIN_ACCESS_TOKEN") == "" {
					return nil, errors.New("ACTIVE requires an authorized User administrator; signup creates NEW_USER")
				}
			}
			state.Email = e
			state.Status = desired
			state.PasswordVerifier, err = bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				return nil, errors.New("invalid password input")
			}
			emailDigest := sha256.Sum256([]byte(origin + "\x00" + e))
			reservation := filepath.Join(root, hex.EncodeToString(emailDigest[:])+".principal")
			if err = privateOutput(reservation, []byte(opID)); err != nil {
				owned, readErr := os.ReadFile(reservation)
				if readErr != nil {
					return nil, errors.New("could not read seed reservation")
				}
				if string(owned) != opID {
					return nil, fmt.Errorf("%w: email already reserved by another seed key", errSeedConflict)
				}
			}
			state.Previous, err = box.matches(ctx, e, "registration")
			if err != nil {
				return nil, err
			}
			state.StartedAt = time.Now().UTC()
			if err = write("starting"); err != nil {
				return nil, err
			}
			_, err = post(ctx, "/code/registration/start", map[string]string{"email": e})
			if err != nil {
				var remote *HTTPError
				if errors.As(err, &remote) && remote.Status >= 400 && remote.Status < 500 {
					stage := "refused"
					if remote.Status == 409 {
						stage = "conflict"
					}
					if saveErr := write(stage); saveErr != nil {
						return nil, saveErr
					}
				}
				return nil, fmt.Errorf("registration start is unconfirmed: %w", err)
			}
			if err = write("waiting"); err != nil {
				return nil, err
			}
		}
		if state.Stage == "conflict" {
			return nil, fmt.Errorf("%w: email rejected by Auth", errSeedConflict)
		}
		// A start response can be lost after SMTP accepted the challenge. In that
		// case the saved mailbox baseline lets us resume without sending it again.
		if state.Stage != "starting" && state.Stage != "waiting" {
			return nil, errors.New("registration checkpoint requires owner inspection: " + state.Stage)
		}
		code, err := box.awaitCode(ctx, e, "registration", state.Previous, state.StartedAt)
		if err != nil {
			return nil, err
		}
		if err = write("verifying"); err != nil {
			return nil, err
		}
		raw, err := post(ctx, "/code/registration/verify", map[string]string{"email": e, "code": code})
		if err != nil {
			return nil, err
		}
		var grant struct {
			Grant string `json:"grant"`
		}
		if json.Unmarshal(raw, &grant) != nil || grant.Grant == "" {
			return nil, errors.New("registration verification missing grant")
		}
		if err = write("completing"); err != nil {
			return nil, err
		}
		raw, err = post(ctx, "/code/registration/complete", map[string]string{"email": e, "grant": grant.Grant, "password": password})
		if err != nil {
			return nil, err
		}
		tokens, err = readSession(raw)
		if err != nil {
			return nil, err
		}
	}
	principalCtx := WithAccessToken(ctx, tokens.Access)
	id, err := authIdentity(principalCtx)
	if err != nil {
		return nil, err
	}
	if state.Principal != "" && state.Principal != id {
		return nil, fmt.Errorf("%w: seed principal changed", errSeedConflict)
	}
	raw, err := OwnerRequest(principalCtx, "GET", "/api/user/v1/users/me", nil, true)
	if err != nil {
		return nil, err
	}
	var profile struct {
		Data struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &profile) != nil || profile.Data.ID != id {
		return nil, errors.New("user projection does not confirm the Auth principal")
	}
	if profile.Data.Status != desired {
		if state.Stage == "completed" || profile.Data.Status != "NEW_USER" || desired != "ACTIVE" {
			return nil, fmt.Errorf("%w: existing User status conflicts with the seed", errSeedConflict)
		}
		token := os.Getenv("DEVCLI_ADMIN_ACCESS_TOKEN")
		if token == "" {
			return nil, errors.New("missing authorized User administrator")
		}
		adminCtx := context.WithValue(WithAccessToken(ctx, token), ownerTargetKey{}, "admin")
		_, err = OwnerRequest(adminCtx, "PATCH", "/api/user/admin/v1/users/"+id+"/status", json.RawMessage(`{"status":"ACTIVE"}`), true)
		if err != nil {
			return nil, fmt.Errorf("user status transition not confirmed: %w", err)
		}
		raw, err = OwnerRequest(principalCtx, "GET", "/api/user/v1/users/me", nil, true)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &profile) != nil || profile.Data.ID != id || profile.Data.Status != desired {
			return nil, errors.New("user status readback mismatch")
		}
	}
	roleData, err := OwnerRequest(principalCtx, "GET", "/api/rbac/v1/principal-role/get?user_id="+id, nil, true)
	if err != nil {
		return nil, err
	}
	var role struct {
		Role string `json:"role"`
	}
	if json.Unmarshal(roleData, &role) != nil || !strings.EqualFold(role.Role, "student") {
		return nil, errors.New("RBAC does not confirm the student's current role")
	}
	reused := state.Stage == "completed"
	state.Principal = id
	state.Previous = nil
	stage := "completed"
	if network != nil {
		stage = "revoking"
	}
	if err = write(stage); err != nil {
		return nil, err
	}
	if v["session-out"] != "" {
		secret, _ := json.Marshal(tokens)
		if err = persistCredential(ctx, secret); err != nil {
			return nil, err
		}
	} else {
		if _, err = post(ctx, "/revoke", map[string]string{"refresh_token": tokens.Refresh}); err != nil {
			return nil, errors.New("identity confirmed but temporary login revocation unconfirmed")
		}
	}
	if network != nil {
		if err = write("completed"); err != nil {
			return nil, err
		}
	}
	return map[string]any{"operation_id": opID, "user_id": id, "role": "student", "status": profile.Data.Status, "reused": reused}, nil
}

type mailbox struct {
	origin string
	client *http.Client
}

func openMailbox() (mailbox, error) {
	u, err := url.Parse(os.Getenv("DEVCLI_MAILPIT_URL"))
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.Port() == "" || u.RawQuery != "" || u.Fragment != "" {
		return mailbox{}, errors.New("DEVCLI_MAILPIT_URL must be a local Mailpit origin")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() {
		return mailbox{}, errors.New("expected a loopback IP literal for Mailpit")
	}
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return mailbox{u.String(), client}, nil
}
func (m mailbox) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", m.origin+path, nil)
	if err != nil {
		return errors.New("invalid mailbox request")
	}
	r, err := m.client.Do(req)
	if err != nil {
		return errors.New("mailbox unavailable")
	}
	defer func() { _ = r.Body.Close() }()
	if r.StatusCode != 200 {
		return errors.New("mailbox request failed")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if dec.Decode(out) != nil {
		return errors.New("invalid mailbox response")
	}
	return nil
}
func (m mailbox) matches(ctx context.Context, email, purpose string, since ...time.Time) ([]string, error) {
	var r struct {
		Messages []struct {
			ID, Subject string
			Created     time.Time
			To          []struct{ Address string }
		}
	}
	if err := m.get(ctx, "/api/v1/search?query="+url.QueryEscape("to:"+email)+"&limit=100", &r); err != nil {
		return nil, err
	}
	var ids []string
	for _, msg := range r.Messages {
		if (len(since) == 0 || (!msg.Created.IsZero() && !msg.Created.Before(since[0].Truncate(time.Second)))) && msg.Subject == "Authentication "+purpose+" code" && len(msg.To) == 1 && strings.EqualFold(msg.To[0].Address, email) {
			ids = append(ids, msg.ID)
		}
	}
	return ids, nil
}

var mailboxIDPattern = regexp.MustCompile("^[A-Za-z0-9-]{1,128}$")
var messageCode = regexp.MustCompile(`Your verification code: ([0-9]{6})\.`)

func (m mailbox) awaitCode(ctx context.Context, email, purpose string, previous []string, started time.Time) (string, error) {
	old := map[string]bool{}
	for _, id := range previous {
		old[id] = true
	}
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()
	for {
		ids, err := m.matches(ctx, email, purpose, started)
		if err != nil {
			return "", err
		}
		var fresh []string
		for _, id := range ids {
			if !old[id] {
				fresh = append(fresh, id)
			}
		}
		if len(fresh) > 1 {
			return "", errors.New("multiple new challenge messages; refusing ambiguous proof")
		}
		if len(fresh) == 1 && mailboxIDPattern.MatchString(fresh[0]) {
			var msg struct {
				Text, Subject string
				To            []struct{ Address string }
			}
			if err = m.get(ctx, "/api/v1/message/"+fresh[0], &msg); err != nil {
				return "", err
			}
			matches := messageCode.FindAllStringSubmatch(msg.Text, 2)
			if msg.Subject != "Authentication "+purpose+" code" || len(msg.To) != 1 || !strings.EqualFold(msg.To[0].Address, email) || len(matches) != 1 {
				return "", errors.New("invalid challenge message")
			}
			return matches[0][1], nil
		}
		select {
		case <-ctx.Done():
			return "", errors.New("no matching challenge message before deadline")
		case <-ticker.C:
		}
	}
}
