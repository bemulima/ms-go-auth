package main

import (
	"errors"
	"sort"
	"time"

	"github.com/example/auth-service/config"
	natsadapter "github.com/example/auth-service/internal/infrastructure/messaging/nats"
	repo "github.com/example/auth-service/internal/infrastructure/persistence/postgres"
	api "github.com/example/auth-service/internal/transport/http/api/v1/handlers"
	privatehttp "github.com/example/auth-service/internal/transport/http/private"
	"github.com/example/auth-service/internal/usecase"
	"github.com/labstack/echo/v4"
	nats "github.com/nats-io/nats.go"
	"gorm.io/gorm"
)

// The only read scopes for the current Student MCP pilot. These are platform
// ceilings, NOT default grants: every scope still requires a registered client,
// persisted explicit consent, and an RBAC-signed per-scope permission decision.
func approvedMCPStudentReadScopes() []string {
	return []string{"calendar:read", "courses:read", "profile:read", "tasks:read"}
}

// A separate opt-in widens only the platform REQUEST ceiling. Every scope
// still requires registered client allowance, stored consent and current RBAC.
func approvedMCPStudentPrivateLearningReadScopes() []string {
	return []string{"calendar:read", "courses:read", "knowledge:read", "lessons:read", "profile:read", "tasks:read"}
}

func approvedMCPStudentReadScopeCeiling(includePrivate bool) []string {
	if includePrivate {
		return approvedMCPStudentPrivateLearningReadScopes()
	}
	return approvedMCPStudentReadScopes()
}

// A widened platform ceiling is not a grant: registered client allowance,
// persisted Student consent and fresh signed RBAC permission must all agree.
func approvedMCPStudentScopes(includeMutations bool) []string {
	return approvedMCPStudentScopeCeiling(includeMutations, false)
}

func approvedMCPStudentScopeCeiling(includeMutations, includePrivate bool) []string {
	if !includeMutations {
		return approvedMCPStudentReadScopeCeiling(includePrivate)
	}
	if includePrivate {
		return []string{"calendar:read", "courses:read", "instances:start", "knowledge:read",
			"lessons:read", "profile:read", "submissions:write", "tasks:read", "validation:run", "workspace:write"}
	}
	return []string{"calendar:read", "courses:read", "instances:start", "profile:read",
		"submissions:write", "tasks:read", "validation:run", "workspace:write"}
}

// authorizePolicyForMCPStudent returns the same operator-approved request
// ceiling used during token exchange. This does NOT grant scopes: an Auth
// registered client, stored Student consent and fresh RBAC signed decision
// are still independently required for each requested permission.
func authorizePolicyForMCPStudent(resource string, scopes []string) usecase.MCPExternalPolicy {
	return usecase.MCPExternalPolicy{
		ResourceURI:          resource,
		AllowedStudentScopes: append([]string(nil), scopes...),
	}
}

// enableMCPStudentAccess is deliberately opt-in. Do not attach frontend JWT
// verification or generic RBAC role ALLOW as an OAuth access-token fallback.
func enableMCPStudentAccess(e *echo.Echo, cfg *config.Config, db *gorm.DB, nc *nats.Conn, studentAuth echo.MiddlewareFunc, mentors ...privatehttp.MCPMentorAccessVerifier) error {
	if e == nil || cfg == nil || db == nil || nc == nil || !cfg.MCPStudentEnabled ||
		studentAuth == nil ||
		cfg.MCPResourceURI == "" || cfg.MCPIssuerURI == "" ||
		cfg.JWTPrivateKey == "" || cfg.JWTPublicKey == "" ||
		cfg.RBACMCPRoleDecisionPublicKey == "" || cfg.RBACMCPScopeDecisionPublicKey == "" ||
		cfg.MCPAccessTTL <= 0 || cfg.MCPAccessTTL > 5*time.Minute {
		return errors.New("MCP external authorization prerequisites unavailable")
	}
	if !db.Migrator().HasTable("auth_mcp_client") || !db.Migrator().HasTable("auth_mcp_consent") ||
		!db.Migrator().HasTable("auth_mcp_authorization_code") {
		return errors.New("MCP external authorization schema unavailable")
	}
	roleSigner, err := usecase.NewMCPStudentRoleProofSigner(cfg.JWTIssuer, cfg.JWTPrivateKey, cfg.JWTPublicKey)
	if err != nil || roleSigner == nil {
		return errors.New("MCP Auth-to-RBAC Student role signer unavailable")
	}
	scopeSigner, err := usecase.NewMCPStudentScopeProofSigner(cfg.JWTIssuer, cfg.JWTPrivateKey, cfg.JWTPublicKey)
	if err != nil || scopeSigner == nil {
		return errors.New("MCP Auth-to-RBAC Student scope signer unavailable")
	}
	tokens, err := usecase.NewMCPExternalAccessJWTAuthority(cfg.MCPIssuerURI, cfg.MCPResourceURI, cfg.JWTPrivateKey, cfg.JWTPublicKey)
	if err != nil {
		return errors.New("MCP external JWT issuer unavailable")
	}
	scopes := approvedMCPStudentScopeCeilingWithHelp(cfg.MCPWriteScopesEnabled, cfg.MCPPrivateLearningReadScopesEnabled, cfg.MCPHelpReadScopesEnabled)
	composer := &usecase.MCPExternalGrantComposer{
		Reader:               repo.NewMCPExternalAuthGrantRepository(db),
		RoleProofSigner:      roleSigner,
		RoleDecisions:        natsadapter.NewMCPStudentRoleClient(nc, cfg.RBACMCPRoleDecisionPublicKey),
		ScopeProofSigner:     scopeSigner,
		ScopeDecisions:       natsadapter.NewMCPStudentScopeClient(nc, cfg.RBACMCPScopeDecisionPublicKey),
		AllowedStudentScopes: scopes,
	}
	verifier := usecase.MCPExternalAccessVerification{Tokens: tokens, Grants: composer}
	var registerErr error
	if cfg.MCPMentorEnabled {
		if len(mentors) != 1 || mentors[0] == nil {
			return errors.New("MCP Mentor verification prerequisites unavailable")
		}
		registerErr = privatehttp.RegisterMCPPersonaAccess(e.Group("/internal"), verifier, mentors[0], cfg.MCPAdapterVerifyCapability, cfg.MCPResourceURI)
	} else {
		registerErr = privatehttp.RegisterMCPAccess(e.Group("/internal"), verifier, cfg.MCPAdapterVerifyCapability, cfg.MCPResourceURI)
	}
	if registerErr != nil {
		return errors.New("MCP issuer-to-adapter verification route unavailable")
	}
	codeRepo := repo.NewMCPExternalCodeRepository(db)
	policy := authorizePolicyForMCPStudent(cfg.MCPResourceURI, scopes)
	authorize := usecase.MCPExternalAuthorizeUsecase{
		Clients: repo.NewMCPExternalClientConsentRepository(db),
		Grants:  composer,
		Codes:   usecase.MCPExternalCodeUsecase{Codes: codeRepo, TTL: 5 * time.Minute},
		Policy:  policy,
	}
	exchange := usecase.MCPExternalTokenExchangeUsecase{
		Codes: codeRepo, Grants: composer,
		Policy: usecase.MCPExternalTokenPolicy{
			Issuer: cfg.MCPIssuerURI, ResourceURI: cfg.MCPResourceURI,
			AllowedStudentScopes: scopes, AccessTTL: cfg.MCPAccessTTL,
		},
	}
	handler := api.MCPExternalOAuthHandler{
		Codes: authorize, Tokens: exchange, Signer: tokens,
		Revoker: repo.NewMCPExternalConsentRevoker(db), Resource: cfg.MCPResourceURI,
	}
	group := e.Group(cfg.HTTPBasePath + "/auth/mcp")
	if cfg.MCPBrowserEnabled {
		if cfg.HTTPBasePath != "/api/v1" {
			return errors.New("MCP browser issuer requires canonical Gateway Auth path")
		}
		handler.ConsentUIURI = cfg.MCPConsentUIURI
		if err := handler.ValidateBrowserUI(); err != nil {
			return err
		}
		metadata, discoveryPath, err := usecase.BuildMCPExternalASMetadata(usecase.MCPExternalASMetadataConfig{
			PublicationApproved:    true,
			Issuer:                 cfg.MCPIssuerURI,
			AuthorizationEndpoint:  cfg.MCPIssuerURI + "/api/auth/v1/auth/mcp/authorize",
			TokenEndpoint:          cfg.MCPIssuerURI + "/api/auth/v1/auth/mcp/token",
			SupportedStudentScopes: scopes,
		})
		if err != nil || discoveryPath != "/.well-known/oauth-authorization-server" {
			return errors.New("MCP authorization-server discovery prerequisites unavailable")
		}
		group.GET("/authorize", handler.StartBrowserAuthorization)
		e.GET(discoveryPath, func(c echo.Context) error {
			c.Response().Header().Set("Cache-Control", "no-store")
			return c.JSON(200, metadata)
		})
	}
	group.POST("/authorization/complete", handler.CompleteAuthorization, studentAuth)
	group.POST("/token", handler.ExchangeToken)
	group.POST("/consent/revoke", handler.RevokeConsent, studentAuth)
	// Browser GET and metadata remain disabled unless explicitly configured;
	// all codes and OAuth access still require Auth-owned consent and fresh RBAC.
	return nil
}

// Help adds an explicit read-only request ceiling, not a default grant.
// Current client, consent, RBAC proof and revocation gates are unchanged.
func approvedMCPStudentScopeCeilingWithHelp(includeMutations, includePrivate, includeHelp bool) []string {
	scopes := append([]string(nil), approvedMCPStudentScopeCeiling(includeMutations, includePrivate)...)
	if includeHelp {
		scopes = append(scopes, "help:read", "help:search")
		sort.Strings(scopes)
	}
	return scopes
}
