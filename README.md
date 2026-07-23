<div align="center">
  <img src="docs/assets/masso-logo.png" alt="maSSO" width="180" />
</div>

# maSSO - Malicious Auth SSO Utility

[![Doyensec Research Island](https://img.shields.io/static/v1?logo=data:image/png;base64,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&link=https://doyensec.com/research.html&message=Research%20Island&&label=Doyensec&color=purple)](https://doyensec.com/research.html)
![GitHub](https://img.shields.io/github/license/doyensec/maSSO?logo=github&color=darkgreen)

A weaponized Single Sign-On (SSO) Identity Provider (IdP) for security testing of OIDC and SAML 2.0 Service Providers, also supporting SCIM protocol.

<div align="center">
  <img src="docs/assets/what-it-does.png" alt="maSSO architecture: IdP on :8081 (SAML/OIDC proxy and signer), dashboard on :8082 (before-sign intercept, mock, settings, SCIM client), SQLite, and example masso oidc CLI with --redirect-uri and --cloudflared" width="900" />
</div>

Why maSSO?

- Operates as a **fully spec-compliant OIDC IdP** and **SAML 2.0 IdP** that target SPs trust
- Includes an optional **SCIM client** for testing, also supports pulling users from target Service Providers
- Lets you set each endpoint independently to **pass-through**, **mock**, **intercept**, or **intercept-before-sign** mode from a local dashboard
- **OIDC & SAML signing intercepts**: For OIDC, capture the upstream-issued `id_token`, edit the JSON, and re-sign with maSSO's RSA key. For SAML, capture unsigned assertion XML, edit it in the structured form and raw XML panes, then sign the edited version
- **Signer tab**: standalone tool for signing and verifying tokens at any time, craft and sign arbitrary JWTs (OIDC mode) or SAML assertion XML (SAML mode), verify signatures, inspect checks, no active flow required
- **Duo mode** (`--duo`): launch two independent IdP instances from a single command, manageable from one dashboard with per-instance color coding, built for cross-organization access tests
- Supports **Cloudflare Quick Tunnels** (`--cloudflared`) for zero-config public exposure

Built on [`zitadel/oidc`](https://github.com/zitadel/oidc) (OIDC IdP) and [`mcguinness/node-samlp`](https://github.com/mcguinness/saml-idp) (SAML IdP).

---

## Installation

### With Docker (recommended for most)

No local Go or Node.js is required. Use Docker Compose with the **oidc** or **saml** profile, map the IdP and (localhost-only) dashboard ports. **Cloudflare Quick Tunnel** in the container is **opt-in** (`MASSO_CLOUDFLARED=1`), like `./masso --cloudflared` locally. All commands, environment variable tables, volume layout, and how the entrypoint passes through flags are in **[USE_AS_DOCKER.md](USE_AS_DOCKER.md)**.

### Manual Build

**Prerequisites**

| Requirement | Notes |
|-------------|--------|
| **Go** | 1.25 or later |
| **Node.js** | 18+ (SAML mode only; `saml-engine` dependencies) |
| **cloudflared** | Optional for **local** `go build` / `./masso --cloudflared` - install from [Cloudflare](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/). For in-container `cloudflared`, see [USE_AS_DOCKER.md](USE_AS_DOCKER.md). |

Install **cloudflared** when you need it:

- **Docs (all platforms):** [Install cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) (pick your OS; includes Linux `.deb` / `.rpm` and direct binaries).
- **macOS (Homebrew):** `brew install cloudflared`
- **Verify:** `cloudflared --version`

Then run maSSO with e.g. `./masso oidc --cloudflared` (see [Tunneling in ADVANCED_USAGE.md](ADVANCED_USAGE.md#tunneling) for Quick Tunnel and manual issuer).

```bash
git clone https://github.com/doyensec/maSSO
cd masso
go build -o masso .
cd saml-engine && npm install && cd ..
```

---

## Usage

```bash
./masso <oidc|saml> [flags]
```

The IdP and dashboard run on **separate ports**. Only the IdP port (`--port`) should be exposed to the internet. The dashboard (`--dash-port`) must remain local.

---


### Quick Examples

```bash
# OIDC - point at a real SP callback
./masso oidc --redirect-uri https://app.example.com/auth/callback

# SAML - run against a real SP
./masso saml --acs https://app.example.com/saml/acs --audience https://app.example.com

# OIDC with Cloudflare tunnel (auto-detect public URL)
./masso oidc --cloudflared

# SAML with Cloudflare tunnel
./masso saml --cloudflared --acs https://sp.com/acs --audience https://sp.com

# OIDC with a manually-managed tunnel
./masso oidc --issuer https://my-tunnel.example.com/

# Duo mode - two OIDC IdPs, one dashboard, for cross-org tests
./masso oidc --duo --name-a "Acme Corp" --name-b "Contoso"

# Duo mode - two SAML IdPs (configure each IdP's ACS/audience from the dashboard Settings tab after startup)
./masso saml --duo
```

---
### Option Flags

#### OIDC Mode

```bash
./masso oidc [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--port` | `8081` | IdP listen port (expose via tunnel) |
| `--dash-port` | `8082` | Dashboard port (keep local) |
| `--issuer` | `http://localhost:<port>/` | Public issuer URL - required for remote SPs |
| `--client-id` | `web` | OIDC Client ID |
| `--client-secret` | `secret` | OIDC Client Secret |
| `--redirect-uri` | `http://localhost:9999/callback` | SP callback URL - exact, glob, or `re:` regex (see below) |
| `--any-redirect` | `false` | Allow any callback URL (`*`) without shell-escaping `*` |
| `--db` | `data.db` | SQLite database path |
| `--cloudflared` | `false` | Auto-tunnel via Cloudflare and use its URL as issuer |
| `--duo` | `false` | Start two IdP instances (A on `--port`, B on `--port-b`) |
| `--port-b` | `--port + 2` | Port for the second IdP in duo mode (skips the default `--dash-port`) |
| `--name-a` | `IdP A` | Label for IdP A shown in the dashboard |
| `--name-b` | `IdP B` | Label for IdP B shown in the dashboard |
| `--color-a` | `#fe9832` | Accent color for IdP A (amber) |
| `--color-b` | `#4a9eff` | Accent color for IdP B (blue) |

**Configure your SP with:**

| Field | Value |
|---|---|
| Discovery URL | `<issuer>.well-known/openid-configuration` |
| Client ID | `web` (or `--client-id`) |
| Client Secret | `secret` (or `--client-secret`) |
| Scopes | `openid profile email` |
| Grant Type | `authorization_code` |
| Token Auth Method | `client_secret_basic` |

##### Redirect URI matching

| Syntax | Mode | Example |
|---|---|---|
| Plain string | Exact | `https://app.example.com/callback` |
| Contains `*` or `?` | Glob ([doublestar](https://github.com/bmatcuk/doublestar)) | `https://app.example.com/*` |
| `re:` prefix | Go regex | `re:https://app\.example\.com/(callback\|auth/cb)` |

> Always quote glob and regex values to prevent shell expansion. Use `--any-redirect` instead of `--redirect-uri '*'` when you need a catch-all.

**Persisted client config:** `--client-id`, `--client-secret`, `--redirect-uri`, and `--any-redirect` are written back to SQLite on each run, so a tunnel run and a follow-up run stay consistent without deleting `data.db`.

---

#### SAML Mode

```bash
./masso saml [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--port` | `8081` | IdP listen port (expose via tunnel) |
| `--dash-port` | `8082` | Dashboard port (keep local) |
| `--issuer` | `http://localhost:<port>/` | Public issuer URL |
| `--acs` | _(empty)_ | SP ACS URL - dynamic from AuthnRequest if omitted |
| `--audience` | _(empty)_ | SP Entity ID / Audience |
| `--node-port` | `7070` | Internal port for the Node.js SAML engine |
| `--db` | `data.db` | SQLite database path |
| `--cloudflared` | `false` | Auto-tunnel via Cloudflare and use its URL as issuer |
| `--duo` | `false` | Start two SAML IdP instances (A on `--port`, B on `--port-b`) |
| `--port-b` | `--port + 2` | Port for the second IdP in duo mode (skips the default `--dash-port`) |
| `--name-a` | `IdP A` | Label for IdP A shown in the dashboard |
| `--name-b` | `IdP B` | Label for IdP B shown in the dashboard |
| `--color-a` | `#fe9832` | Accent color for IdP A |
| `--color-b` | `#4a9eff` | Accent color for IdP B |

**Configure your SP with:**

| Field | Value |
|---|---|
| IdP Metadata URL | `<issuer>metadata` |
| IdP SSO URL | `<issuer>saml/sso` |
| IdP Entity ID | `<issuer>` |
| IdP Certificate | `saml-engine/idp-public-cert.pem` |
| NameID Format | `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` |
| Binding | `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST` |

---

#### SCIM Client

maSSO acts as a SCIM client to push users to or pull users from a target SP.

```bash
./masso [oidc|saml] --scim-url https://sp.example.com/scim/v2 [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--scim-url` | _(empty)_ | Target SP SCIM base URL (enables SCIM tab in dashboard) |
| `--scim-token` | _(empty)_ | API token |
| `--scim-token-type` | `Bearer` | Auth scheme: `Bearer`, `Basic`, or custom header name |
| `--scim-tls-skip-verify` | `false` | Skip TLS verification for SCIM requests |

---
#### Advanced Usage Docs

**[ADVANCED_USAGE.md](ADVANCED_USAGE.md)** - extra details on tunneling/issuer, interception modes, and endpoint tables.  
**[USE_AS_DOCKER.md](USE_AS_DOCKER.md)** - Docker and Docker Compose (profiles, ports, environment variables, in-container Quick Tunnel).

---

## :handshake: Contributing

maSSO thrives on community contributions. Whether you are a developer, researcher, or bug hunter, your feedback and pull requests help improve the project for everyone. Please use the [GitHub issue tracker](https://github.com/doyensec/maSSO/issues) for reports and discussion.

This project is developed with support from [Doyensec](https://doyensec.com/research.html).

![Doyensec Research](https://raw.githubusercontent.com/doyensec/inql/master/docs/doyensec_logo.svg)
