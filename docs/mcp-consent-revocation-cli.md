# Disposable Student MCP consent revocation CLI

The developer CLI exposes the existing authenticated Student consent-revocation route. No new HTTP route, client provisioning operation, grant, role assignment or schema change is introduced.

```sh
go run ./cmd/ms-go-auth-cli auth revoke-mcp-consent --input -
```

Supply one JSON object through stdin containing exactly the existing Auth payload fields:

```json
{"client_id":"test-client","resource":"https://127.0.0.1:8443/mcp"}
```

Use the separately provisioned private disposable target binding and the existing DEVCLI_MODE, DEVCLI_NAMESPACE, DEVCLI_GATEWAY_URL, DEVCLI_TARGET_FILE and DEVCLI_ACCESS_TOKEN configuration. The token must be the authenticated Student session, not a client MCP access token. The authorized Gateway origin must be HTTPS with a trusted certificate. Never disable TLS verification.

The command requires the exact bound MCP resource, rejects persistent mode and does not accept a Student ID or consent ID. The Auth endpoint determines the Student from the session. HTTP 204 produces only `{"status":"revoked"}`; failures, including unexpected 2xx statuses, do not produce that receipt. The caller must independently verify that the old MCP grant is denied after revocation.

This operation does not create OAuth clients, create consent or grant permissions. Those remain explicit Auth and RBAC owner provisioning responsibilities. No live runtime operation is performed by the source tests.
