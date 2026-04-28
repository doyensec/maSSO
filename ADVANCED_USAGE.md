> **Run maSSO in Docker?** [USE_AS_DOCKER.md](USE_AS_DOCKER.md) covers Docker Compose, profiles, ports, environment variables, and in-container Quick Tunnel.

## Tunneling

Without `--issuer`, maSSO defaults to `http://localhost:<port>/`. Remote SPs might not allow localhost endpoints, and the `iss` claim or SAML assertion issuer will mismatch. Setting `--issuer` propagates the URL into discovery, metadata, token claims, and assertion issuers.

### Option A - Cloudflare Quick Tunnel (zero-config)

No account or token required. Ephemeral URL, valid for the lifetime of the process.

```bash
./masso oidc --cloudflared
```

maSSO starts `cloudflared`, parses the `https://xxxx.trycloudflare.com` URL from its output, and sets `--issuer` automatically. The dashboard Settings tab shows the live tunnel URL.

### Option B - Manual

```bash
./masso oidc --issuer https://my-tunnel.example.com/
```

Any tunnel that forwards to `0.0.0.0:<port>` works (ngrok, Cloudflare named tunnels, SSH port forwarding, etc.).

---

## Interception Modes

Each endpoint can be set independently from the dashboard. Available modes vary by endpoint type.

| Mode | Behaviour |
|---|---|
| **Pass-through** | Normal IdP behaviour - traffic is logged but not modified |
| **Mock** | Return a fixed pre-configured response; the real IdP is not called |
| **Intercept** | Buffer the real response, push it to the dashboard, block until the operator releases it (with optional edits) |
| **Intercept (Before Sign)** | Capture content before signing - SAML assertion XML before `samlp` signs it, or OIDC `id_token` payload before re-signing |
| **Intercept (Response)** | *(SAML `/saml/sso` only)* - Capture the already-signed HTTP POST before it is forwarded; useful for signature-stripping tests |

---

## Before-Sign Interception

### OIDC - JWT Payload Editor

When `/oauth/token` is set to **Intercept (Before Sign)**:

1. maSSO buffers the real token endpoint response.
2. It decodes the `id_token` JWT payload and presents the raw JSON to the dashboard operator.
3. The operator edits any claim (`sub`, `email`, `groups`, custom claims - anything).
4. maSSO re-signs the modified payload with its own RSA private key using RS256.
5. The new JWT passes SP signature verification because the matching public key is served at `/keys` (JWKS).

The SP receives a cryptographically valid `id_token` containing exactly what the operator typed.

### SAML - Assertion XML Editor

When `/saml/sso` is set to **Intercept (Before Sign)**:

1. The Node.js engine builds the SAML assertion but has not signed it yet.
2. The unsigned XML is sent to the Go interceptor via an internal HTTP call.
3. The interceptor pushes it to the dashboard WebSocket.
4. The operator edits the assertion using a **split-pane editor**:
   - **Left** - Structured form: NameID, Conditions (NotBefore / NotOnOrAfter / Audience), and per-attribute fields (name, value, NameFormat).
   - **Right** - Raw XML textarea, synchronized with the form in real time.
5. The modified XML is returned to Node.js, which signs it with the SAML IdP private key.
6. The SP receives a **cryptographically valid** SAML Response with attacker-controlled content.

Full SAML IdP settings reference (signing algorithms, attribute mappings, SP overrides): **[docs/saml-settings.md](docs/saml-settings.md)**.

---

## Attacker Dashboard

`http://127.0.0.1:8082/dashboard` - local only, adapts automatically to OIDC or SAML mode.

- **Endpoints tab** - per-endpoint mode selector; mock response editor.
- **Intercept queue** - live WebSocket feed; blocked requests wait here until released.
- **Flow log** - full HTTP/1.1 wire-format log of every request and response.
- **Users tab** - create, edit, and delete test users stored in SQLite.
- **Settings tab** - issuer URL, tunnel URL (if `--cloudflared`), OIDC token lifetimes, client credentials, and SAML IdP options.
- **SCIM tab** - *(with `--scim-url`)* import SP users, run attack payloads against `/Users` and `/Groups`.

---

## Keys and Certificates

All cryptographic material is auto-generated on first run. Nothing is hardcoded.

| Material | Location | Lifetime |
|---|---|---|
| OIDC AES session key | `crypto.key` (next to DB) | Persisted - reused across restarts |
| OIDC JWT signing key | In-memory RSA 2048 | Ephemeral - regenerated each startup |
| SAML IdP certificate | `saml-engine/idp-public-cert.pem` | Persisted - generated once if missing |
| SAML IdP private key | `saml-engine/idp-private-key.pem` | Persisted - generated once if missing |
| SAML session secret | Environment variable | Ephemeral - random 32-byte hex per startup |

To force fresh keys or certificates, delete the relevant files and restart.

---

## Test Clients

Pre-built test clients live in `test/`. Each accepts flags to target a remote maSSO instance (e.g. running behind a tunnel). Full usage: **[docs/test-clients.md](docs/test-clients.md)**.

| Directory | Client | Purpose |
|---|---|---|
| `test/oidc-client/` | `vulncorp-client` | Authorization Code + PKCE RP with ID token validation |
| `test/oidc-client-dynreg/` | `dynreg-client` | Dynamic registration (RFC 7591), introspection, revocation |
| `test/oidc-client-mcp/` | `mcp-client` | Protected Resource Metadata, RFC 8414 AS Metadata, MCP session headers |
| `test/saml-sp/` | `saml-sp` | SAML SP - generates AuthnRequests, validates assertions and attributes |
| `test/scim-sp/` | `scim-sp` | SCIM SP - tests User/Group provisioning and token authentication |

```bash
# Build and run any test client (example: OIDC RP against a tunneled maSSO)
cd test/oidc-client && go build -o vulncorp-client .
MASSO_IDP=https://random-name.trycloudflare.com/ ./vulncorp-client
# or: ./vulncorp-client --idp https://random-name.trycloudflare.com/
```

---

## Endpoint Reference

### OIDC

| Path | Purpose |
|---|---|
| `/.well-known/openid-configuration` | OIDC Discovery |
| `/authorize` | Authorization endpoint |
| `/oauth/token` | Token endpoint |
| `/userinfo` | UserInfo endpoint |
| `/keys` | JWKS |
| `/register` | Dynamic Client Registration (RFC 7591) |
| `/register/{client_id}` | Dynamic Client Management - GET / PUT / DELETE (RFC 7592) |
| `/oauth/introspect` | Token Introspection (RFC 7662) |
| `/oauth/revoke` | Token Revocation (RFC 7009) |
| `/end_session` | Session termination |
| `/device_authorization` | Device Authorization (RFC 8628) |
| `/as/par` | Pushed Authorization Requests (RFC 9126) |
| `/.well-known/oauth-protected-resource` | Protected Resource Metadata (RFC 9728) |
| `/.well-known/oauth-authorization-server` | OAuth AS Metadata (RFC 8414) |

### SAML

| Path | Purpose |
|---|---|
| `/metadata` | IdP Metadata XML |
| `/saml/sso` | Single Sign-On (HTTP-Redirect + HTTP-POST) |
| `/saml/slo` | Single Logout |
| `/signin` | Post-login relay (Go → Node.js) |
