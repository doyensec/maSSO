# Using maSSO with Docker and Docker Compose

This guide is for **container-based** runs. For a local `go build` and `./masso` binary, see the main [README](README.md) under **Manual build**.

---

## When to use this

- You want to run maSSO **without** installing Go, Node.js, or `npm install` in `saml-engine/`
- You want a **repeatable** environment (CI, team laptops, a lab image)

You can also build the same `Dockerfile` and use **`docker run`** with a custom `command` if you do not use Compose.

---

## Quick Start - Build & Run Way 

```bash
docker build -t masso:local .
```

Run (example, OIDC):

```bash
docker run --rm -p 8081:8081 -p 127.0.0.1:8082:8082 -v masso-data:/app/data \
  masso:local oidc --issuer http://localhost:8081/ --client-id web --client-secret secret \
  --redirect-uri http://localhost:9999/callback
```

Adjust flags and ports as needed. When `MASSO_CLOUDFLARED` is **unset**, the entrypoint does **not** add `--cloudflared` (same as Compose). Use `docker run -e MASSO_CLOUDFLARED=1 ...` to enable the in-container Quick Tunnel.

---
## Quick start - Docker Compose Way

From the repository root, where [`docker-compose.yml`](docker-compose.yml) lives (you can edit its maSSO flags), run:

**OIDC profile**

```bash
docker compose --profile oidc up --build
```

**SAML profile**
For SAML you can pass `aud` and other required params as env variables,more info below.

```bash
SAML_ACS_URL=https://sp.example.com/acs \
SAML_AUDIENCE=https://sp.example.com \
MASSO_ISSUER=https://<your-tunnel-or-public-host>/ \
docker compose --profile saml up --build
```

- **Quick Tunnel (opt-in):** `MASSO_CLOUDFLARED` defaults to **`0`** (same as local runs without `--cloudflared`). Set `MASSO_CLOUDFLARED=1` to run `cloudflared` **in the container**; the public issuer is the printed `https://*.trycloudflare.com` URL (check container logs). Otherwise use `MASSO_ISSUER` and a tunnel or reverse proxy on the **host** to the mapped IdP port
- **IdP (HTTP)** is published on the host as `0.0.0.0:${MASSO_PORT:-8081}` (default **8081**). If you are **not** using the in-container tunnel, expose that port through your tunnel to the SP
- **Dashboard** is bound to **127.0.0.1** only: `http://127.0.0.1:${MASSO_DASH_PORT:-8082}/dashboard` (default **8082**). Do not publish the dashboard port to the public internet. Be smart and access it locally with SSH port forward if you run maSSO on a server
- **Data** (SQLite, OIDC key material next to the DB per app layout, etc.) is stored in a named **volume** (see the `volumes` section in [`docker-compose.yml`](docker-compose.yml))

---

## Compose profiles

The file defines two services, each gated by a **profile** (so a plain `docker compose up` without a profile may start **nothing**):

| Profile | Service    | `command` (first args) | Typical use  |
|--------|------------|-------------------------|----------------|
| `oidc` | `masso-oidc`  | `oidc` + issuer & OIDC client flags | Malicious OIDC IdP |
| `saml` | `masso-saml` | `saml` + issuer, `--acs`, `--audience` | Malicious SAML IdP |

Use exactly one profile for a single deployment:

```bash
docker compose --profile oidc up --build
docker compose --profile saml up --build
```

---

## Environment variables (host → Compose)

Values are passed into the container; the Compose `command` string-interpolates them. **Common:**

| Variable | Default | Description |
|----------|---------|-------------|
| `MASSO_ISSUER` | `http://localhost:8081/` | Public issuer URL. With `MASSO_CLOUDFLARED=1`, the process overwrites the issuer with the Quick Tunnel URL **after** startup. With the default `MASSO_CLOUDFLARED=0`, this value (plus your own tunnel to the published IdP port) is what clients should use. |
| `MASSO_PORT` | `8081` | Host port mapped to **8081** inside the container (IdP). |
| `MASSO_DASH_PORT` | `8082` | Host port for dashboard (**127.0.0.1** binding on host). |
| `MASSO_CLOUDFLARED` | `0` | **Default `0`:** no in-container tunnel (like `./masso` without `--cloudflared`). Set to **`1`** to run **cloudflared** inside the container and set issuer to `https://*.trycloudflare.com` (see below). |

**OIDC only (`profile: oidc`):**

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_CLIENT_ID` | `web` | Registered client id |
| `OIDC_CLIENT_SECRET` | `secret` | Client secret |
| `OIDC_REDIRECT_URI` | `http://localhost:9999/callback` | Redirect URI (must be allowed by the IdP) |

**SAML only (`profile: saml`):**

| Variable | Default | Description |
|----------|---------|-------------|
| `SAML_ACS_URL` | _(empty)_ | SP ACS URL; can be empty if you rely on the AuthnRequest. |
| `SAML_AUDIENCE` | _(empty)_ | SP entity ID / audience |

The **default** `command` in [`docker-compose.yml`](docker-compose.yml) does not list every maSSO flag. To add e.g. `--scim-url`, **extend** `command` in a local override file or one-off `docker run` (see [Custom flags](#custom-flags-beyond-the-default-command)).


---

## Ports (inside the container)

By default maSSO listens on **8081** (IdP) and **8082** (dashboard). Compose maps `MASSO_PORT` and `MASSO_DASH_PORT` to those. If you pass **`--port`** / **`--dash-port`** in a custom `command`, change the Compose `ports` section to match, or the mapping will be wrong.

---

## Custom flags beyond the default `command`

The final invocation (after the entrypoint prepends data directory and host binding) is the mode token plus the Compose `command` tail, e.g. for OIDC:

`./masso oidc --db /app/data/data.db --dash-host 0.0.0.0 [ --cloudflared ] --issuer ... --client-id ...`

To add **more** flags, add them to the `command` list in Compose (after the default args) or use `docker run` with a full `command`, for example:

- `--scim-url`, `--scim-token`, …
- different `--port` / `--dash-port` (and adjust published ports accordingly)
- `--node-port` (SAML Node engine; default 7070 in-process)

Ways to do it:

1. **`docker-compose.override.yml`** (commonly gitignored) to replace or extend `command:`
2. **`docker compose run`** / **`docker run`** with an explicit `command` array
3. A **local** copy of the compose file if you do not want to add an override

---

## Volumes and persistence

Named volumes keep **`/app/data`**, including the SQLite file (`data.db`) and related persisted files. Removing the named volume (or the stack) deletes that state unless you use a **bind mount** to a host directory and keep the files on disk.

---


## See also

- [README](README.md) – overview, manual build, CLI flag tables, test clients pointer
- [ADVANCED_USAGE.md](ADVANCED_USAGE.md) – tunneling concepts, interception modes, architecture, endpoint reference
- [docs/test-clients.md](docs/test-clients.md) – test RPs/SPs against a remote maSSO
