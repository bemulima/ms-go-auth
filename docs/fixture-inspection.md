# TEST student fixture inspection

[Dependency #87](https://github.com/bemulima/learning-platform-business/issues/87) adds an internal Go reader. It exposes no network route, CLI command or runtime switch. No deployed process calls it yet. Existing signup, signin, seed, migrations and status changes are unchanged.

## Owner composition

The Auth composition root provides `newFixtureInspector(db, publicKey, guard)`. Supply the dedicated disposable TEST PostgreSQL pool and the independently provisioned Ed25519 public key. The constructor binds `repo.NewFixtureReader` to `fixture.NewInspector` without opening a connection. The trusted supervisor must hold the reviewed lease and supply a live guard. It must corroborate both revisions, the actual database binding, data readiness, isolation and the exact student operation from independent sources. Copying fields from the supplied grant into the guard invalidates this check.

Call `Inspect(ctx, grant, signature, key, email, password)` with a deadline. Supply the reviewed credentials privately and erase the caller’s buffer after use. Retain neither the inputs nor the signature in reports. The inspector compares the full observation before the database read and after checking the result. It returns only a state and a sanitized error.

## Signed statement

Auth and User verify the same Ed25519 signature over the exact UTF-8 output of Go `json.Marshal(Grant)`, with no final newline. Version `fixture.test.v1` orders the fields as follows.

```text
schema namespace run_id auth_revision user_revision data_sha256 fixture_sha256 principal_id action status issued_at expires_at
```

The two times are integer Unix seconds, valid from issue through the instant before expiry, for at most 300 seconds. All other fields are strings. The run ID uses 32 lowercase hexadecimal characters, each owner revision uses 40 and each digest uses 64. The fixture digest is SHA-256 over the seed key bytes, a single zero byte, then the canonical lowercase reserved email. This digest identifies the pair. Authority requires both the signature and independent guard. The admission reader checks the signature on the exact bytes and rejects any input that does not round-trip to that encoding.

| Action | Signed principal | Required Auth state | Required User observation |
| --- | --- | --- | --- |
| `seed` | Empty string | ABSENT | No projection for this fixture |
| `reuse` | Exact UUID | PRESENT | Same UUID and requested status |
| `activate` | Newly confirmed UUID | PRESENT | Same UUID in NEW_USER, requested status ACTIVE |

The closed role is student. A seed requesting ACTIVE does not authorize a status change. After registration an independent, freshly signed activate grant must bind the resulting principal. Both services must inspect that grant before any conditional User transition. A separate owner execution boundary must enforce current privileges, the one-use journal and conflict handling at mutation time.

## Read guarantees and limitations

The adapter takes a read-only repeatable-read snapshot and silences query logging for that session. ABSENT requires successful zero counts for both the account and signup reservation. PRESENT requires the matching verified account, exactly one completed owned signup with an unchanged credential verifier, no pending principal restriction and a matching bcrypt credential. Passwords must be valid UTF-8, 8–72 bytes without NUL. Hashes with cost above 12 are rejected to bound work. A reservation, an orphan record, an incompatible credential or a mismatched identity blocks reuse. Missing evidence, an outage, a lost transaction result, an invalid signature, expiry or drift prevents admission.

This observation covers Auth account and signup persistence. It cannot attest Mailpit, a pending email challenge, readiness of the verification store, a seed checkpoint, User status or RBAC authority. The trusted integration must correlate the run, fixture reservation, current serving image and other owner checks separately. A successful observation cannot be replayed as runtime permission. LIVE remains disabled until the supervisor, grants, owner integrations and target are independently qualified.

Run `go test -count=1 ./internal/usecase/fixture ./internal/infrastructure/persistence/postgres` for source coverage. The repository tests use a controlled database driver with the real GORM adapter. They make no live PostgreSQL connection.

## Scoped TEST admission for #87

After constructing the inspector, call `inspector.BindAdmission(ownerKey, current)`
in trusted Auth composition. Supply a separate Ed25519 public key for the
Auth policy authority. Only the operator provisions this key and the grant
verification key. The current-approval reader takes a context and obtains the
actual lease digest and the active detached owner signature from the trusted
owner policy source. Revocation, uncertainty and loss of the lease must cause
an error. Never read a caller's approval from a request, cache a successful
decision or generate an approval in the reader.

The returned [reader](../internal/usecase/fixture/admission.go) accepts
`Read(ctx, rawGrant, grantSignature, leaseSHA256, seedKey, email, password)`.
Use the supervisor's held generation for `leaseSHA256`. The deadline and the
grant's 300-second ceiling still apply. The input is limited to 1024 bytes.
The two services receive the same canonical grant and grant signature. Only
Auth receives a transient password buffer.

The owner signs the exact UTF-8 bytes of a compact Go JSON object in this
field order with no trailing newline. The authority must evaluate the
operation independently before signing.

| Field | Required value |
| --- | --- |
| `schema` | `fixture.approval.v1` |
| `owner` | `ms-go-auth` |
| `lease_sha256` | 64 lowercase hexadecimal characters for the current held generation |
| `grant_key_sha256` | Lowercase hexadecimal SHA-256 of the provisioned grant public key bytes |
| `permission` | `student.seed`, `student.reuse` or `student.activate` for the exact action |
| `before` | `ABSENT` for seed, the signed status for reuse, or `NEW_USER` for activation |
| `grant` | Nested canonical `fixture.test.v1` object, including both revisions, principal and validity interval |

The permission is checked on every guard call, including before lookup
and before returning the result. Approval of seed targeting ACTIVE cannot
be used to activate a principal. Activation needs a fresh grant and approval
for its allocated UUID. A denied or unavailable decision returns UNKNOWN
and a fixed error. A verified data conflict returns CONFLICT and an error.
Neither result permits continuation.

This interface is read-only. It does not install a signer, policy feed,
transport, write path or runtime switch. Live use still requires verified
TEST isolation, current owner authority and deployment provenance. Any write
needs a separate one-use decision and atomic enforcement by the owner at the
approved execution boundary. Keep input bytes and signatures out of logs.
