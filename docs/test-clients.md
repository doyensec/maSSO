# Test Clients

Pre-built clients for exercising every maSSO feature against a local or tunneled instance.

All clients live in `test/` and accept flags to point at a remote maSSO deployment (e.g. running behind a Cloudflare tunnel).

**Tunneled IdP (recommended ergonomics):**

- Set environment **`MASSO_IDP`** or **`MASSO_ISSUER`** to your maSSO public base (e.g. `https://abc.trycloudflare.com/`) so defaults are not `localhost` without repeating flags.
- **OIDC / dynreg / MCP** also support **`--idp <url>`** as a short form of `--issuer` / `--resource-server` (if set, it wins over the long flag).
- **SAML SP** already uses `--idp`; the same env vars set its default.
- **SCIM SP:** use **`--public-url https://...`** (or env **`MASSO_SCIM_SP_URL`**) when the SCIM test server is exposed via a tunnel, so the printed `masso --scim-url` examples are correct.

---

## Build

Each client is a self-contained Go binary. Build from the client directory:

```bash
cd test/<client-dir> && go build -o <binary-name> .
```

Or build everything at once:

```bash
for d in test/*/; do (cd "$d" && go build . 2>/dev/null); done
```

---

## OIDC Client - `test/oidc-client/`

Authorization Code + PKCE relying party. Validates the ID token, displays all claims, and logs each flow step.

```bash
cd test/oidc-client && go build -o vulncorp-client .

# Local maSSO
./vulncorp-client

# Against a tunneled maSSO
./vulncorp-client --idp https://random-name.trycloudflare.com/
# or: MASSO_IDP=https://x.trycloudflare.com/ ./vulncorp-client
```

| Flag / env | Default | Description |
|---|---|---|
| `MASSO_IDP` / `MASSO_ISSUER` | _(empty)_ | Default for `--issuer` when set |
| `--issuer` | see env or `http://localhost:8081/` | maSSO OIDC issuer URL |
| `--idp` | _(empty)_ | If set, overrides `--issuer` |
| `--port` | `9999` | Local port for the RP callback server |
| `--client-id` | `web` | OIDC Client ID (must match maSSO config) |
| `--client-secret` | `secret` | OIDC Client Secret |

---

## Dynamic Registration Client - `test/oidc-client-dynreg/`

Exercises RFC 7591 dynamic client registration, token introspection (RFC 7662), and token revocation (RFC 7009).

```bash
cd test/oidc-client-dynreg && go build -o dynreg-client .

./dynreg-client
./dynreg-client --idp https://random-name.trycloudflare.com/
```

| Flag / env | Default | Description |
|---|---|---|
| `MASSO_IDP` / `MASSO_ISSUER` | _(empty)_ | Default for `--issuer` when set |
| `--issuer` | see env or `http://localhost:8081/` | maSSO OIDC issuer URL |
| `--idp` | _(empty)_ | If set, overrides `--issuer` |
| `--port` | `9998` | Local port for the RP callback server |

---

## MCP Agent Client - `test/oidc-client-mcp/`

Tests OAuth 2.0 Protected Resource Metadata (RFC 9728), Authorization Server Metadata (RFC 8414), and MCP session headers. Simulates an AI agent / MCP client authenticating via maSSO.

```bash
cd test/oidc-client-mcp && go build -o mcp-client .

./mcp-client
./mcp-client --idp https://random-name.trycloudflare.com/
```

| Flag / env | Default | Description |
|---|---|---|
| `MASSO_IDP` / `MASSO_ISSUER` | _(empty)_ | Default for `--resource-server` when set |
| `--resource-server` | see env or `http://localhost:8081/` | maSSO / IdP base URL |
| `--idp` | _(empty)_ | If set, overrides `--resource-server` |
| `--port` | `9997` | Local port for the OAuth callback server |
| `--client-id` | `mcp` | OAuth Client ID |
| `--client-secret` | `secret` | OAuth Client Secret |

---

## SAML SP - `test/saml-sp/`

SAML 2.0 Service Provider. Generates AuthnRequests (HTTP-Redirect binding), receives and parses SAML Responses (HTTP-POST binding), validates assertion structure and attributes, and displays results.

```bash
cd test/saml-sp && go build -o saml-sp .

./saml-sp
./saml-sp --idp https://random-name.trycloudflare.com
```

| Flag | Default | Description |
|---|---|---|
| `MASSO_IDP` / `MASSO_ISSUER` | _(empty)_ | Default for `--idp` when set |
| `--idp` | see env or `http://localhost:8081` | maSSO IdP base URL (no path) |
| `--port` | `4000` | Local port for the SP ACS server |

---

## SCIM SP - `test/scim-sp/`

SCIM 2.0 Service Provider. Tests User and Group provisioning, token-based authentication, and resource lifecycle validation. Use alongside `--scim-url` on the maSSO side.

```bash
cd test/scim-sp && go build -o scim-sp .

# Default token
./scim-sp

# Custom bearer token
./scim-sp --token your-secret-token

# If the SCIM server is on a tunnel, set public URL (printed examples use it for --scim-url)
MASSO_SCIM_SP_URL=https://y.trycloudflare.com ./scim-sp
# or: ./scim-sp --public-url https://y.trycloudflare.com

# Then point maSSO at the printed SCIM v2 URL
./masso oidc --scim-url http://localhost:5000/scim/v2 --scim-token your-secret-token
```

| Flag / env | Default | Description |
|---|---|---|
| `--port` | `5000` | Listen port |
| `MASSO_SCIM_SP_URL` | _(empty)_ | Default for `--public-url` when set |
| `--public-url` | `http://localhost:PORT` | Public base for startup banner and `masso --scim-url` copy-paste when tunneled |
| `--token` | `test-scim-token` | Expected Bearer token (empty = no authentication) |

---

## Duo SP - `test/duo-sp/`

Unlike the clients above, `duo-sp` targets **duo mode** specifically: one SP that
can authenticate against **two** IdP instances (A and B) over **both** OIDC and
SAML, and shows which one issued each credential. It doesn't use `MASSO_IDP` /
`--idp` — instead, `--idp-a`/`--idp-b` only seed initial values, and its own
**Settings tab** (in the browser UI) lets you repoint either IdP at any base URL
at runtime, including two `trycloudflare.com` tunnel URLs, with no restart.

```bash
cd test/duo-sp && go build -o duo-sp .
./duo-sp   # open http://localhost:9999, then use the Settings tab to point
           # "a" / "b" at your two maSSO duo instances (local or tunneled)
```

Full details, including the manual credential **Verifier tab**: [`test/duo-sp/README.md`](../test/duo-sp/README.md) and [ADVANCED_USAGE.md → Duo Mode](../ADVANCED_USAGE.md#duo-mode).

---

## Using Test Clients with a Tunnel

When maSSO is running behind a Cloudflare or other tunnel, point the client at the public IdP base (env **or** flags):

```bash
export MASSO_IDP=https://random-name.trycloudflare.com/
./vulncorp-client
./dynreg-client
./mcp-client
./saml-sp

# Or explicitly:
./vulncorp-client --idp https://random-name.trycloudflare.com/
./saml-sp --idp https://random-name.trycloudflare.com
./mcp-client --idp https://random-name.trycloudflare.com/
```

The SCIM SP runs locally and does not need tunnel configuration - only maSSO's `--scim-url` needs to point at the correct local address.
