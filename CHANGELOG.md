# Changelog

All notable changes to MASSO are documented here. The project follows semantic versioning; releases align with the Go module / git tags.

## Unreleased

### Dashboard

- **Fix**: restored the header **"Mute notifications" toggle** for pending-intercept desktop notifications, dropped in an earlier duo-mode/Signer-tab commit. Lets you quiet notifications after granting browser permission, without revoking OS-level permission. Not instance-scoped — muting applies uniformly across single mode and both duo-mode IdPs, since intercepts from either instance flow through the same notification path.

### Signer Tab

- **OIDC JWT signer**: sign arbitrary JSON claim sets with maSSO's RSA private key (RS256) directly from the dashboard — no active flow required. The resulting JWT passes SP signature verification because the matching public key is served at `/keys`.
- **OIDC JWT verifier**: paste any JWT; maSSO checks structure, RS256 signature, `exp`, and `nbf`, and reports each check in a per-condition table.
- **SAML assertion signer**: edit a raw SAML Assertion XML byte-for-byte and sign it via the Node.js SAML engine. Returns a base64-encoded `SAMLResponse` ready to POST to the SP.
- **SAML assertion verifier**: paste a base64-encoded `SAMLResponse`; maSSO checks XML-DSIG signature, `NotOnOrAfter`, `NotBefore`, and `NameID` presence.
- All four signer endpoints are also available per-instance in duo mode at `/dashboard/api/instances/{idx}/signer/*`.

### Duo Mode

- **`--duo` flag**: start two fully independent IdP instances from a single command. Supports both OIDC and SAML modes.
- **`--port-b`**: port for the second IdP instance (defaults to `--port + 2`, skipping the default `--dash-port` slot). maSSO exits at startup if `--port-b` and `--dash-port` collide. In SAML mode, the second Node.js SAML engine binds to `--node-port + 1` automatically.
- **`--name-a` / `--name-b`**: display labels for each instance in the dashboard (default: `IdP A`, `IdP B`).
- **`--color-a` / `--color-b`**: hex accent colors for each instance in the dashboard (defaults: `#fe9832` amber, `#4a9eff` blue).
- **Dashboard top bar** gains IdP selector pills in duo mode; clicking a pill switches all instance-specific panels (Endpoints, Intercept queue, Flow Log, Settings, Signer) to that instance and reconnects the WebSocket. Users and SCIM remain shared. A colored bar across the top of the tabs header tracks the selected instance's accent color.
- **Independent signing keys per instance**: each IdP signs with its own key material — an OIDC RSA key with a distinct `kid` (served at that instance's `/keys`) and a separate SAML certificate/key (advertised in that instance's `/metadata`). The Signer tab signs with the selected instance's key. IdP A and IdP B never share a signing key.
- **Per-instance API routes** registered at `/dashboard/api/instances/{idx}/...` and `/dashboard/ws/{idx}` — same handler surface as single mode, scoped to the selected instance engine.
- **Combined flow log** at `/dashboard/api/instances/combined/flowlog` merges entries from all instances sorted by timestamp, each tagged with `instance_idx`, `instance_name`, and `instance_color`.
- **Per-instance settings persistence**: endpoint configs (mode / mock / SAML config) and OIDC token settings are stored and restored separately per instance via an instance-keyed SQLite schema (`endpoint_configs` gains an `instance` column with `(instance, path)` primary key; OIDC config keyed per instance in `settings`). Edits to one IdP never clobber the other, and single mode uses instance 0 — so duo-mode edits do not leak into a later single-mode run. Legacy databases are migrated automatically, assigning existing rows to instance 0.
- Both instances share the SQLite user database; test accounts need no duplication.
- **`--cloudflared` tunnels both IdPs**: duo mode establishes a separate Cloudflare Quick Tunnel per instance, so IdP A and IdP B each get their own public `https://<name>.trycloudflare.com/` issuer. IdP A's tunnel is required; IdP B's is best-effort and falls back to `http://localhost:<port-b>/` with a warning if it cannot be established. Both tunnels are terminated on shutdown.
- **Per-instance issuer in the dashboard**: `/dashboard/api/info` and `/dashboard/api/instances` now report each instance's own `issuer` and `issuer_source`, and selecting an IdP shows its real issuer (its own tunnel URL in cloudflared mode) in the Settings tab instead of a fabricated `http://localhost:<port>/`.
- **Login page is IdP-aware in duo mode**: each instance's sign-in page shows the IdP name above the maSSO logo and themes the page (accent border, buttons, focus) with that IdP's color, so testers always know which org they are authenticating against. The "Pick test account" shortcut now sits above the credential form with an "OR" divider making clear that username/password is the alternative.
- **Fix**: dynamically-registered OIDC clients (RFC 7591 `/register`) were visible from **both** duo instances instead of being isolated per IdP — `storage.NewStorage()` shared one package-level client map across instance A and B's `Storage` objects. Each instance now gets its own copy, so a client registered on IdP B's `/register` correctly 404s on IdP A's `/register/{client_id}` and vice versa.
- **Docker Compose**: `MASSO_DUO=1` (with optional `MASSO_PORT_B`, default `8083`) starts duo mode from `docker-compose.yml`/`docker run` — the entrypoint adds `--duo --port-b`, and both `oidc`/`saml` services already publish the matching port mapping (unused when `MASSO_DUO` is unset). See [USE_AS_DOCKER.md](USE_AS_DOCKER.md#duo-mode).

### Protocol / IdP

- **Single source of truth** for `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` via the `oidcmeta` package; aligns with [zitadel/oidc](https://github.com/zitadel/oidc) routes (including **revocation at `/revoke`**, not `/oauth/revoke`, matching the embedded provider).
- **OpenID discovery** `scopes_supported` is driven by the same list as `op.Config.SupportedScopes` (`groups`, `phone`, `address`, example `custom_scope`, etc.).
- **`groups` scope**: userinfo, ID token / access token private claims, and `GroupsForUser()` (`storage/groups.go`).
- **Token endpoint auth methods** in metadata: `none`, `client_secret_basic`, `client_secret_post`, `private_key_jwt` to match the provider configuration.
- **Metadata self-check** and **drift** helpers in `oidcmeta` (tests assert auxiliary metadata ↔ synthetic discovery for URL and scope/auth fields).

### Test Clients

- **`test/duo-sp` Settings tab**: the `--idp-a`/`--idp-b`/`--name-a`/`--name-b` flags now only seed initial values — a new Settings tab lets you repoint either IdP at any base URL (different ports, container-mapped ports, or a `trycloudflare.com` tunnel) at runtime from the UI, with live reachability feedback and no restart required.
- **Fix**: reachability probing (`probeBoth`) always checked both the OIDC discovery and SAML metadata endpoints, but when a base URL was totally unreachable it only ever surfaced the OIDC-shaped error — misleading when the target instance is actually SAML-only. Errors are now reported against the base URL itself (`unreachable at <base>: <raw dial error>`) instead of naming whichever endpoint happened to be probed first.

### Operations

- **Rate limiting**: [go-chi/httprate](https://github.com/go-chi/httprate) on the IdP router - **400 requests / minute / IP** on all IdP HTTP routes (authorization server port).

### Dependencies

- Go module pins `github.com/zitadel/oidc/v3` as in `go.mod` (see **Supported stack** in README). Upgrade deliberately and re-run `go test ./...` plus manual OIDC smoke tests.
