# CAP-77 isolated OAuth fixture

Auth's existing completion API requires a **persisted** registered client and
consent; it does not create consent from a request. The new operator command
is strictly for a synthetic, explicitly consented test account, and not a
public consent API. It does not mint tokens, bypass PKCE or change RBAC.
Run only after local explicit approval of these four exact disposable
consents. The earlier Help editor permission approval is not OAuth consent.

Create the synthetic Student through normal Auth signup using
`cap77-<run_id>-oauth@example.test` and obtain a real ordinary access session.
Check its actual Student role via existing owner paths. Use a fresh cluster
with cluster_name help74-<run_id> and Auth DB lw_help_test_<run_id>_auth,
the actual restricted DB owner over loopback, and a synthetic resource
https://cap77-<run_id>.example.test/mcp matching Auth/MCP config.
Set private environment CAP77_AUTH_DATABASE_URL, CAP77_AUTH_DB_USER,
CAP77_AUTH_ORIGIN (direct local Auth HTTP), CAP77_OAUTH_STUDENT_ID,
CAP77_OAUTH_STUDENT_TOKEN, HELP74_ISOLATED_RUN. After explicit separate
approval set APP_ENV=local-operator and
CAP77_AUTH_CONSENT_APPROVAL=DISPOSABLE_ONLY:<run_id>.

```sh
go run ./cmd/ms-go-auth-cap77-fixture
```

All four client/consent pairs are atomic, bound to the exact synthetic
email, live Auth session and run, and expire after 30 minutes. Replay
returns inserted=0 only while all four exact original consents remain
active; no renewal, adoption, scope union or role assignment. Each client
has one exact loopback callback URI (the fixture parses the redirect, never
follows it). The negative control uses courses:read, not an empty/invalid
OAuth grant. Normal authorization-code exchange and token introspection
must still perform live Auth/RBAC checks. Keep credentials out of evidence.
This source command has NOT_RUN locally; no actual consent was created here.
