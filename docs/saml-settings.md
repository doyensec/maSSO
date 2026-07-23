# SAML IdP Settings Reference

The **Settings** tab in the attacker dashboard exposes all runtime-configurable options for the Node.js SAML engine. Settings are persisted in SQLite and applied on every request - no restart required.

All fields correspond to [`mcguinness/node-samlp`](https://github.com/mcguinness/node-samlp) options.

---

## Identity

| Setting | Description | Default |
|---|---|---|
| **Issuer ID** | EntityID / Issuer value in assertions - overrides the value derived from `--issuer` | maSSO issuer URL |
| **NameID Field** | User model field used as the NameID value (e.g. `email`, `username`) | `email` |
| **NameID Format** | SAML NameID format URN | `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` |

---

## Signing

| Setting | Description | Default |
|---|---|---|
| **Sign Response** | Sign the outer SAML `<Response>` element | `true` |
| **Sign Assertion** | Sign the inner `<Assertion>` element | `true` |
| **Digest Algorithm** | `sha1`, `sha256`, `sha512` | `sha256` |
| **Signature Algorithm** | `rsa-sha1`, `rsa-sha256`, `rsa-sha512` | `rsa-sha256` |

Both can be disabled independently to test SP signature-stripping and partial-signature attacks.

---

## Assertion Behavior

| Setting | Description | Default |
|---|---|---|
| **Lifetime (seconds)** | Assertion validity window - sets `NotOnOrAfter` | `3600` |
| **AuthnContext Class** | `AuthnContextClassRef` URN (e.g. `PasswordProtectedTransport`, `unspecified`) | samlp default |
| **Attribute Name Format** | Default NameFormat for all attributes: `basic`, `uri`, `unspecified` | `basic` |
| **Include Attribute Name Format** | Whether to include `NameFormat` on `<Attribute>` elements | `true` |

---

## SP Configuration Overrides

Override the values sent by the SP's AuthnRequest. Useful for testing misconfiguration scenarios such as open redirect via ACS override, audience mismatch, or destination spoofing.

| Setting | Description |
|---|---|
| **ACS URL** | Override the Assertion Consumer Service URL in the response |
| **Audience** | Override `<AudienceRestriction>` - normally the SP Entity ID |
| **Recipient** | Override `SubjectConfirmationData/@Recipient` |
| **Destination** | Override `<Response @Destination>` |
| **Allow ACS URL in Request** | Whether to honour the ACS URL carried in the AuthnRequest (`allowRequestAcsUrl`) |
| **Force AuthN** | Force re-authentication even if the user has an active session (default: `true` - set `false` to allow silent SSO reuse) |
| **RelayState** | Override the RelayState value echoed back to the SP |
| **Session Index** | Override `<AuthnStatement @SessionIndex>` |

---

## Attribute Mappings

Map user profile fields to SAML attribute names and NameFormats. Each mapping entry specifies:

| Column | Description | Example |
|---|---|---|
| **User Field** | Dot-path into the user model | `email`, `username`, `extra.department` |
| **SAML Attribute Name** | Attribute name in the assertion | `email`, `urn:oid:0.9.2342.19200300.100.1.1` |
| **Format** | `basic`, `uri`, `unspecified`, or a full URN | `uri` |

If no mappings are configured, maSSO falls back to default legacy mappings: `email` and `groups` (or `["admin"]` if `is_admin` is set).

**Example - map `email` to OID and `groups` to a custom URN:**

| User Field | SAML Attribute Name | Format |
|---|---|---|
| `email` | `urn:oid:0.9.2342.19200300.100.1.3` | `uri` |
| `groups` | `https://app.example.com/claims/groups` | `uri` |

---

## Before-Sign Interception - Split-Pane Editor

When `/saml/sso` is set to **Intercept (Before Sign)**, each intercepted assertion is presented in a two-pane card:

**Left pane - structured form**

- *Subject*: NameID value and NameID Format selector (emailAddress, transient, persistent, unspecified, X509SubjectName, WindowsDomainQualifiedName, Kerberos).
- *Conditions*: NotBefore, NotOnOrAfter, Audience URI.
- *Attributes*: add/remove rows with Name, Value, and NameFormat per attribute.

**Right pane - raw XML**

Full assertion XML. Synchronized with the form in real time: editing a form field immediately reflects in the XML, and editing the XML immediately updates the form fields. A **Format XML** button re-indents the raw pane.

Click **Release** to sign and forward the (modified) assertion to the SP.
