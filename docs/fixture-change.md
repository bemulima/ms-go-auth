# ERL-86 · TEST owner operations

Only the trusted TEST supervisor can compose these internal adapters. No public
route, scenario flag or automatic migration installs them. The dedicated
test/fixture_decision.sql schema must exist only in the reviewed disposable
database. Never reuse a MAIN pool. Bind one FixtureTarget to a dedicated writer
and independently verify its identity against the inspector and the held lease.
Keep all competing writers out for the full operation, including ordinary signup.

Read approvals and joint change signatures are separate. Reuse is read-only.
Resolve Reviewed from the protected intent and the current lease, never the request.
Seed reserves the normal signup operation. A reservation is pending until proof, User and RBAC acknowledgements and completion have been independently confirmed.

Persist the decision digest, original lease digest, UUID and action before writing.
On ambiguity do not retry. Under a fresh read authorization, reconstruct
ReceiptQuery from the protected intent and confirm the local commit. Missing or
conflicting evidence is inconclusive. Require separate business readback from
both owners before reporting success. No secret values belong in the journal.

## Joint owner build

The private Go composition in `pkg/erltest` requires the build tag
`erl_test_owner`. Normal server builds do not import it. Bind one attested
TEST pool per service. The supervisor must supply independently verified
keys, a durable intent and exclusive lease. Recheck the joint decision at
the commit boundary. Readback within the same operation must retain the
same pools and lease. Separate recovery requires a fresh read decision
for the original run. No CLI, HTTP or NATS endpoint is added.

## TEST signup adapters

Run `make erl-signup-unit` offline. The tests use a
synthetic verification repository and role acknowledgements.

BindRuntime requires a dedicated, already attested TEST pool, the current
parent operation and its reviewed internal IPv4 /24. The supervisor must
recheck container IDs and literal addresses on that same network, the
lease and the fixed RBAC subjects. For seed only, supply the TEST store principal and the signup
signing key matching the independently reviewed RBAC public key. The
adapter needs the same TEST email-code HMAC key as Auth. Pass only the
registration grant returned by VerifyEmailCode after normal email verification.
Use RegistrationFingerprint to bind the reviewed allocation to that grant.
The adapter calls grant_consume once for registration after reserving the
reviewed decision, operation and UUID. It never accepts a raw email code
as a grant, requests another code, issues tokens or retries a failed write.
A failure after reservation requires reconciliation even if no user exists.
The signed fixture only tests the store contract using a synthetic repository.
Real email delivery and the TEST cluster still require independent validation.
For activation or reuse omit the material and public key. These actions
only read the student role. Close the clients on exit, including failure.
No automatic retry. A lost acknowledgement requires reconciliation.

Run `make erl-owner-unit` for the TEST decision code and its tests. The default server build excludes these files.
