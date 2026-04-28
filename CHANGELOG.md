# Changelog

All notable changes to MASSO are documented here. The project follows semantic versioning; releases align with the Go module / git tags.

## Unreleased

### Protocol / IdP

- **Single source of truth** for `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` via the `oidcmeta` package; aligns with [zitadel/oidc](https://github.com/zitadel/oidc) routes (including **revocation at `/revoke`**, not `/oauth/revoke`, matching the embedded provider).
- **OpenID discovery** `scopes_supported` is driven by the same list as `op.Config.SupportedScopes` (`groups`, `phone`, `address`, example `custom_scope`, etc.).
- **`groups` scope**: userinfo, ID token / access token private claims, and `GroupsForUser()` (`storage/groups.go`).
- **Token endpoint auth methods** in metadata: `none`, `client_secret_basic`, `client_secret_post`, `private_key_jwt` to match the provider configuration.
- **Metadata self-check** and **drift** helpers in `oidcmeta` (tests assert auxiliary metadata ↔ synthetic discovery for URL and scope/auth fields).

### Operations

- **Rate limiting**: [go-chi/httprate](https://github.com/go-chi/httprate) on the IdP router - **400 requests / minute / IP** on all IdP HTTP routes (authorization server port).

### Dependencies

- Go module pins `github.com/zitadel/oidc/v3` as in `go.mod` (see **Supported stack** in README). Upgrade deliberately and re-run `go test ./...` plus manual OIDC smoke tests.
