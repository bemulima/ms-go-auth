package usecase

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/example/auth-service/internal/domain"
)

var fixtureNamespace = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var fixtureUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var ErrMCPFixtureDenied = errors.New("disposable MCP fixture denied")

func validFixtureGateway(gateway string) bool {
	u, err := url.Parse(gateway)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != gateway || strings.ContainsAny(gateway, "#\\") {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port > 0 && port <= 65535 && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

// No permission or token is issued here. The real OAuth flow still performs
// its normal Auth and signed RBAC checks. Only explicit disposable fixture
// setup can pre-stage a fixed courses:read grant for a verified synthetic user.
func ApplyMCPFixture(ctx context.Context, store domain.MCPFixtureStore, mode, namespace, gateway, verifiedSubject string, command domain.MCPFixtureCommand, disable bool) (domain.MCPFixtureReceipt, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || mode != "disposable" || !fixtureNamespace.MatchString(namespace) || !validFixtureGateway(gateway) ||
		!fixtureUUID.MatchString(command.ConsentID) || !fixtureUUID.MatchString(command.StudentID) || command.ClientID != "verification-"+namespace+"-"+command.ConsentID ||
		!strings.HasPrefix(command.Email, "learner-") || !strings.HasSuffix(command.Email, "@verification.invalid") || !fixtureUUID.MatchString(strings.TrimSuffix(strings.TrimPrefix(command.Email, "learner-"), "@verification.invalid")) ||
		command.RedirectURI != gateway+"/mcp/callback" || (command.Resource != gateway+"/mcp" && command.Resource != "https://verification-"+namespace+".invalid/mcp") ||
		(!disable && command.StudentID != verifiedSubject) {
		return domain.MCPFixtureReceipt{}, ErrMCPFixtureDenied
	}
	out, err := store.ApplyMCPFixture(ctx, namespace, command, disable)
	if err != nil || out.ClientID != command.ClientID || out.ConsentID != command.ConsentID || out.StudentID != command.StudentID || out.Resource != command.Resource ||
		(!disable && (out.Status != "prepared" || out.ExpiresAt.IsZero())) || (disable && out.Status != "disabled" && out.Status != "absent") {
		return domain.MCPFixtureReceipt{}, ErrMCPFixtureDenied
	}
	return out, nil
}
