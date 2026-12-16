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
