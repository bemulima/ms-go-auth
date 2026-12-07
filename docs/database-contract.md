# Database contract

auth_user owns normalized email and optional password hash. auth_identity owns provider/subject links with uniqueness per provider subject and per user/provider. auth_refresh_token stores hashed refresh session identifiers and revocation/expiry. Refresh rotation locks the owning principal, conditionally consumes exactly one unexpired unrevoked token and inserts its replacement in the same PostgreSQL transaction. An insert failure before commit rolls back consumption; a commit error or lost commit response can leave the outcome unknown and must not be treated as proof that the old token remains usable. Password reset takes the same principal lock before revoking sessions. auth_oauth_transaction stores hashed one-time state, PKCE verifier, return target, expiry, and consumption.

Refresh is a single-use operation. When a commit or HTTP response is lost, callers must treat the outcome as unknown; a retry of the consumed token is rejected. Without a durable encrypted response receipt, recovering the issued pair is not possible and the user must authenticate again. Logout racing refresh is linearized against the old refresh row: a logout that wins prevents rotation, whereas a rotation that wins has already produced a new session and a later logout of the old token fails rather than falsely claiming to revoke that replacement.

## Migration lifecycle

`task migrate-up` is the canonical repository-owned migration command. It targets the `postgres` service in this repository's `docker-compose.yml` by default, applies `migrations/*.up.sql` in filename order, and records each applied filename, up/down checksum, kind, and timestamp in `auth_schema_migration`. Repeated execution is idempotent; a changed checksum for an applied migration fails closed. `task migrate-status` is read-only and reports applied, pending, environment-excluded, unknown, missing-rollback, and checksum-mismatched files without creating the evidence table.

Databases created by the former untracked migration path are adopted by running `task migrate-up`: idempotent schema SQL is re-evaluated and evidence is recorded. `task migrate-down` fails closed when it detects owned auth tables without migration evidence, unknown/removed evidence entries, or checksum drift. A database containing applied local-seed evidence can be rolled back only with an explicit `MIGRATION_ENV=local` or `MIGRATION_ENV=dev`, preventing production-mode fixture deletion.

The `0002_seed_auth_users` fixture is local-development data, not production data. It is applied only when callers explicitly set `MIGRATION_ENV=local` or `MIGRATION_ENV=dev`. The safe default is `production`, which applies schema migrations while reporting the seed as excluded; if local-seed evidence already exists, non-local migration commands fail closed instead of accepting fixture identities. Before any non-local schema evidence is adopted, migration-up transactionally locks `auth_user` against concurrent writes and rejects any canonical fixture UUID or normalized fixture email already present; a final check before commit prevents evidence/identity split state, and seed evidence is never synthesized.

Local/dev seed application locks `auth_user` against concurrent writes and preflights all seven canonical `(id,email)` pairs in the same transaction as the seed: each pair may be absent or already exact, but a fixture ID or normalized fixture email mapped to any other identity fails closed. After the seed SQL and again after evidence insertion, all seven exact pairs and the absence of conflicting normalized identities are verified before commit; any mismatch rolls back both seed changes and evidence. A legacy local database containing all seven exact pairs and no evidence is therefore adopted idempotently with the canonical checksum and without duplicate identities. Do not log or expose fixture credential material.

`0021_seed_local_admin_verified` confirms the canonical `admin@example.com` fixture in both fresh and existing `local` or `dev` databases. The migration matches the fixture UUID and email together and changes only `auth_user.email_verified`. Its rollback preserves the confirmation because the account may have been confirmed independently before this migration.

Downstream infrastructure for the local alpha stack must use this canonical invocation:

```sh
MIGRATION_ENV=local task migrate-up
```

An infrastructure orchestrator may override `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME`, or `DB_SERVICE` while invoking the same task. The Postgres service must already be running; migration commands do not start or restart services.

Migrations are ordered and reversible. Never expose password hashes, state hashes, PKCE verifiers, or refresh hashes.

Startup schema changes are controlled by `AUTH_DB_MIGRATE_ON_START`, which
defaults to `true` for backwards compatibility. Set it to `false` during a
rollout where the owner migration runner applies the forward migrations before
the service starts; this skips the extension creation, compatibility `ALTER`,
and GORM `AutoMigrate` statements as one gate.

## Native migration execution

`task migrate-status:native` and `task migrate:native` use the same
`scripts/migrate.sh` implementation and ordered `migrations/*.sql` files as
Docker mode. The native adapter derives a PostgreSQL DSN for the `lw_auth`
role and database from the approved infrastructure environment. On a machine
without a host `psql` client, the adapter uses the client already present in
the shared PostgreSQL container without changing the target endpoint or role.

Native application startup sets `AUTH_DB_MIGRATE_ON_START=false`; run the
owner migration task before starting the application process.

## Disposable migration verification

`task migration-integration-test` runs the local, production-mode and legacy
migration scenarios in three unique disposable Compose projects. Their PostgreSQL
containers use Unix sockets and need no Docker networks or published ports.
`.ai/testing/provisioners/auth-postgres-migration.v1.json` pins
the PostgreSQL image digest, Docker Engine 29.8.1 and Compose 5.5.1; the testing
manifest binds its exact SHA256. Both CI workflows install the matching tools
and verify the Compose release asset checksum before execution.

The existing lifecycle invokes `test/integration/migration_provisioner.py` for
each declared start, readiness and cleanup stage using its generated
`COMPOSE_FILE` and unique `COMPOSE_PROJECT_NAME`. Start and cleanup have 60-second
timeouts. Readiness requires an exact `SELECT 1` result within 60 seconds. The
exit trap attempts cleanup of all generated projects, including after startup
or scenario failure, removes their volumes and temporary files, and reports
cleanup failure through a nonzero exit status. Runtime version mismatch fails
before resources are created. This command uses no shared native database.

The harness clears ambient native migration endpoint overrides and fixes its
disposable database/user/service identity. It watches the original Task parent
and reaps owned provisioner children on cancellation. Canonical migration and
SQL commands also watch that parent, including inside shell substitutions;
they stop their own child process groups before fixture cleanup.

## Durable signup completion

Migration `0004_signup_completion` adds `auth_signup_completion`. The unique
normalized `(email, proof_fingerprint)` key selects a random immutable operation
UUID and reserved principal UUID before proof consumption. The fingerprint is
SHA256 over length-framed domain/email/trimmed-code bytes; no raw proof is stored.
It remains low entropy and must not be treated as authentication evidence.

Pending operations contain no credential or principal row. A verified operation
freezes the exact receipt operation, email, password hash, and original hard-TTL
expiry. `EnsureSignupPrincipal` creates the reserved Auth user and sets
`principal_created` in one transaction; retries must match this ownership marker
and the exact reserved identity/credential. No existing-email account is adopted.
The verified-to-completed CAS is terminal and commits before one signup token
attempt, requiring a fresh receipt for code completion. Password-authenticated
repair may perform the same CAS after expiry for the exact verified credential.
Token issue callers read pending state and fail closed on lookup failure.

No completion rows are deleted during recovery or compensated remotely.
Rollback locks the completion table and refuses any retained operation, including
terminal tombstones, so ownership and replay denial cannot silently disappear.
The empty-table rollback is reversible. Startup AutoMigrate includes the model
under the existing `AUTH_DB_MIGRATE_ON_START` gate; production rollout should use
the owner migration runner. Repository migration/ownership integration tests run
only when `T16_AUTH_REPOSITORY_INTEGRATION=true` against a root-owned loopback
`AUTH_TEST_DATABASE_URL` ending `_test`, using a fresh isolated schema.

Auth also owns the identity-store verification schema and named functions described in [verification storage](verification-storage.md). PostgreSQL and Tarantool retain separate transaction/recovery boundaries.

## Confirmed email registration

Migration `0005_email_verified` adds the account confirmation flag. The email-first
code/grant path creates no Auth user before code verification and password
completion. It consumes a grant from Auth-owned Tarantool, then records its HMAC
fingerprint in the existing signup completion table and creates the reserved
principal with `email_verified=true`. Existing User/RBAC acknowledgement and
terminal completion gates apply before a real refresh session is persisted.

## Password recovery revocation

`authUserRepo.ResetPassword` locks the local-password account row and updates its
password hash/timestamp plus revokes all unrevoked `auth_refresh_token` rows in
one PostgreSQL transaction. OAuth-only rows with a NULL password cannot acquire
one through this method. Access JWTs refer to the persisted session through their
`sid` claim; `VerifyToken` requires that session to remain active, so reset takes
effect before their JWT TTL elapses. Recovery does not create a new session.

## Proposed MCP external Student OAuth code store (MCP-00C2; NOT ACTIVE)

Draft migration `0007_mcp_external_codes` defines empty Auth-owned `auth_mcp_client`, `auth_mcp_consent`, and `auth_mcp_authorization_code` tables. External authorization codes are stored only as SHA-256 hashes and redeemed by a conditional single-row `UPDATE ... RETURNING` bound to the exact Student, registered client, redirect URI, resource audience and still-active consent/scopes. These tables are separate from Google/GitHub login state and website/IDE refresh sessions. User deletion cascades consent and codes; client deletion requires explicit cleanup. Rollback fails with retained clients, consent or codes (including expired/consumed rows). The source-only design and mandatory isolated SQL/security tests are in [MCP-00C2](mcp00-external-code-store-source.md). No migration has been applied and no Auth OAuth authorization-server or token endpoint is registered.

MCP-00C3C adds a read-only Auth-owned repository query to recheck active client,
consent, confirmed Auth user and exact scopes after code consumption. It also
requires the absence of an unfinished signup completion for the principal.
The current scope arrays are projected through PostgreSQL JSON conversion,
validated for uniqueness and exact token grammar, and never treated as a
substitute for a fresh **signed RBAC** Student permission decision. The SQL
readback does not implement the final token-grant port or issue access tokens.
See [MCP-00C3C](mcp00-external-auth-grant-readback-source.md) for the guarded
disposable PostgreSQL test and still-missing runtime authorization boundary.

## Mentor MCP Foundation

See [isolated Mentor OAuth and delegation](mcp-mentor-oauth.md) for the additive, default-off contract. No live schema/runtime activation is implied by source verification.
