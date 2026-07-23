# duo-sp: one SP for maSSO duo mode (OIDC + SAML)

A single Service Provider test client that authenticates against **both** duo IdP
instances (A and B), over **both** protocols (OIDC and SAML), from one app and one
browser session. Use it to test cross-organization scenarios against a single SP,
e.g. confirm the SP correctly tells "Acme Corp" apart from "Contoso Corp".

The SP fully verifies whatever it receives and shows which IdP issued it:

- **OIDC**: ID-token signature (RS256 against that IdP's JWKS), issuer, audience,
  nonce, expiry.
- **SAML**: response XML structure, status, issuer, `InResponseTo`, destination,
  NameID, signature presence, and conditions.

Because each duo instance has its **own** signing key (OIDC), the SP verifies each
ID token against the correct IdP's JWKS, so a token from Org B will not validate
as Org A.

## Build

```bash
cd test/duo-sp
go build -o duo-sp .
```

## Run

```bash
./duo-sp
# defaults: SP on :9999, IdP A = http://localhost:8081, IdP B = http://localhost:8083
```

Then open <http://localhost:9999> and pick an IdP + protocol.

### Flags

These only seed the **initial** values; the **Settings** tab (below) can repoint
`a`/`b` at any URL at runtime, no restart needed.

| Flag | Default | Meaning |
|---|---|---|
| `--port` | `9999` | SP port. `9999` matches maSSO's default client redirect URI, so OIDC works with no extra setup. |
| `--idp-a` | `http://localhost:8081` | Base URL of duo IdP A |
| `--idp-b` | `http://localhost:8083` | Base URL of duo IdP B |
| `--name-a` | `Acme Corp` | Display name for IdP A |
| `--name-b` | `Contoso Corp` | Display name for IdP B |
| `--client-id` | `web` | OIDC client ID (shared across both duo instances) |
| `--client-secret` | `secret` | OIDC client secret |

## Settings tab

Instead of restarting `duo-sp` with new `--idp-a`/`--idp-b`/`--name-a`/`--name-b`
flags, open the **Settings** tab and edit each IdP's display name and base URL
directly, then click **Save**. This is the easiest way to point the SP at:

- A maSSO instance on non-default ports (e.g. `--port-b` overridden).
- Two `https://*.trycloudflare.com` tunnel URLs when testing `--duo --cloudflared`
  (Docker or local), paste each instance's live tunnel URL from the maSSO startup
  banner or `/dashboard/api/info`.
- A maSSO instance running in a container reached through a mapped host port that
  differs from the container's internal port.

Saving re-probes both URLs immediately and shows OIDC/SAML reachability inline, so
you'll know right away if a URL is wrong. The change applies instantly to the next
login and to the Verifier tab; no restart, and no CLI flags required at all if you
just leave the defaults and reconfigure from the UI on first load.

## Testing OIDC duo

```bash
# Terminal 1, two OIDC IdPs (A :8081, B :8083, dashboard :8082)
./masso oidc --duo

# Terminal 2, the SP
cd test/duo-sp && ./duo-sp
```

Open <http://localhost:9999>, click **Login via OIDC** under Acme, sign in
(`testing@example.com` / `verysecure`), then log out and repeat under Contoso.
The banner and issuer show which IdP authenticated you.

> OIDC uses the shared `web` client whose default redirect URI is
> `http://localhost:9999/callback`. If you change `--port`, add the new
> `http://localhost:<port>/callback` under **Settings → OIDC Client** in the
> dashboard (the registration is shared by both instances).

## Testing SAML duo

`--acs`/`--audience` aren't accepted together with `--duo` (each only has one
obvious target once there are two IdPs - configure them per instance from the
dashboard's **Settings** tab instead, if you want a fixed value). Without them,
each IdP falls back to the ACS from the SP's AuthnRequest, which already
matches duo-sp's real ACS - no extra setup needed:

```bash
# Terminal 1, two SAML IdPs
./masso saml --duo

# Terminal 2, the SP
cd test/duo-sp && ./duo-sp
```

Open <http://localhost:9999>, click **Login via SAML** under either org, and sign
in. The SP receives the signed assertion on `/saml/acs` and shows the NameID,
attributes, and validation checks.

## Verifier tab

The **Verifier** tab lets you paste a signed credential from maSSO and check it by
hand against a chosen IdP's public key, no login flow required:

- **JWT (OIDC):** paste a compact JWT (e.g. an `id_token`, or one built in the
  dashboard's Signer tab). The SP fetches the selected IdP's **JWKS** and verifies
  the RS256 signature, issuer, and expiry.
- **SAML Response:** paste a base64 `SAMLResponse` or raw XML. The SP fetches the
  selected IdP's **metadata signing certificate** and cryptographically verifies
  the XML-DSIG signature on the Response and/or Assertion, plus structural checks.

Pick the IdP to verify **against**. Because each duo instance has its own key, a
credential minted by IdP A **fails** when verified against IdP B: the signature or
key-lookup check goes red. That is the whole point of duo mode: a token from Org B
must not validate as Org A.

> Handy source of test credentials: the maSSO dashboard's **Signer** tab (or its
> `/dashboard/api/instances/{0,1}/signer/*` endpoints) mints a JWT or signed
> SAMLResponse per instance that you can paste straight into this Verifier.

## Notes

- **The login page adapts to maSSO's mode.** maSSO runs as *either* an OIDC or a
  SAML IdP, so the SP probes each IdP on page load and shows only the buttons that
  will work, OIDC buttons for `masso oidc --duo`, SAML buttons for
  `masso saml --duo`. Reload the page after switching maSSO between modes. (If you
  see "Not reachable", maSSO isn't running at that URL yet.)
- Both protocols share one SP session cookie; **log out** before switching IdPs to
  start a clean flow.
- Users are shared across both duo instances (same SQLite DB), so the same test
  accounts work everywhere.
- The core SP (login/verify flows) is stdlib-only. The **Verifier tab's** SAML
  signature check uses [`goxmldsig`](https://github.com/russellhaering/goxmldsig)
  (and `beevik/etree`) for XML-DSIG; OIDC/JWT verification remains pure stdlib.
