# Disposable public MCP fixture owner operations

The existing developer CLI has two explicit operator-only commands:
`auth prepare-mcp-fixture --input=-` and `auth disable-mcp-fixture --input=-`.
These are not a product client-registration or user-consent API. The service
does not mount an HTTP grant endpoint. The fixture writes only Auth-owned
tables in a separately approved disposable database; the actual OAuth code,
PKCE exchange, consent revocation and signed RBAC authority remain unchanged.

Require DEVCLI_MODE=disposable, a matching private DEVCLI_TARGET_FILE,
DEVCLI_NAMESPACE (1..32 lowercase alphanumeric/hyphen), exact numeric
loopback HTTPS DEVCLI_GATEWAY_URL with explicit port, and DEVCLI_MCP_AUTH_DB_FILE
(absolute private regular JSON owned by the operator). Database binding schema
verification-owner-db.v1: namespace, owner=ms-go-auth, host=127.0.0.1, port,
database=verification_<namespace with underscores>_auth,
user=<database>_operator, password. No ambient PostgreSQL settings or DSN;
the operator must verify the isolated runtime, database ownership and
least privileges. The actual DB identity and elevated role attributes are
checked before mutation. No migrations are executed. Trust the approved local
TLS CA; do not disable certificate checks.

The stdin JSON contains client_id (verification-<namespace>-<consent_id>),
consent_id (fresh UUIDv4), student_id (verified synthetic UUIDv4),
email (learner-<UUIDv4>@verification.invalid), resource (Gateway /mcp or the
exact reserved https://verification-<namespace>.invalid/mcp for a distinct
issuer test), redirect_uri (Gateway /mcp/callback). Preparation also requires
the matching Student's normal DEVCLI_ACCESS_TOKEN, confirmed via Auth /me.
The existing verified account and completed signup condition are checked in
the Auth store. Only courses:read is staged, expiring in 30 minutes. Client
and consent are created atomically, exact replay retains the same receipt and
expiry, conflicting or revoked inputs fail closed. Disable revokes the exact
consent and disables its client without deleting codes or audit history.
Absent cleanup is safe; an existing different client or consent is not adopted.

Five focused tests passed in an extracted Go 1.23 source module (three
usecase, two repository helper tests); no PostgreSQL or actual owner CLI
composition, full source gates or independent review were executed. Real
integration acceptance must include atomicity, conflict/replay and cleanup
against the disposable DB and real OAuth issuer.
