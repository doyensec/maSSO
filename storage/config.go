package storage

type SAMLAttributeMapping struct {
	UserField string `json:"user_field"` // e.g. "email", "extra.groups"
	SAMLName  string `json:"saml_name"`  // e.g. "email", "urn:oid:..."
	Format    string `json:"format"`     // "uri", "basic", "unspecified"
}

// SAMLConfig holds runtime settings for the SAML IdP engine.
// All fields correspond to samlp options (mcguinness/saml-idp compatible).
type SAMLConfig struct {
	// Identity
	IssuerID     string `json:"issuer_id,omitempty"`      // EntityID / Issuer override
	NameIDField  string `json:"name_id_field,omitempty"`  // user field for NameID (e.g. "email")
	NameIDFormat string `json:"name_id_format,omitempty"` // SAML NameID format URN

	// Attribute mappings
	Mappings []SAMLAttributeMapping `json:"mappings,omitempty"`

	// Signing
	SignResponse       *bool  `json:"sign_response,omitempty"`       // default: true
	SignAssertion      *bool  `json:"sign_assertion,omitempty"`      // default: true
	DigestAlgorithm    string `json:"digest_algorithm,omitempty"`    // sha1, sha256, sha512
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"` // rsa-sha1, rsa-sha256, rsa-sha512

	// Assertion lifetime
	LifetimeInSeconds int `json:"lifetime_in_seconds,omitempty"` // default: 3600

	// Attributes
	IncludeAttributeNameFormat *bool  `json:"include_attribute_name_format,omitempty"` // default: true
	AttributeNameFormat        string `json:"attribute_name_format,omitempty"`         // default: basic

	// AuthnContext
	AuthnContextClassRef string `json:"authn_context_class_ref,omitempty"` // e.g. PasswordProtectedTransport

	// SP configuration overrides
	AcsUrl      string `json:"acs_url,omitempty"`     // ACS URL override
	Audience    string `json:"audience,omitempty"`    // Audience/Recipient override
	Recipient   string `json:"recipient,omitempty"`   // Recipient override
	Destination string `json:"destination,omitempty"` // Destination override

	// Misc
	AllowRequestAcsUrl *bool  `json:"allow_request_acs_url,omitempty"` // default: true
	ForceAuthn         *bool  `json:"force_authn,omitempty"`
	RelayState         string `json:"relay_state,omitempty"`
	SessionIndex       string `json:"session_index,omitempty"`
}

type EndpointConfig struct {
	Mode         string      `json:"mode"` // "passthrough", "mock", "intercept", "intercept-response", "intercept-jwt"
	MockResponse string      `json:"mock_response"`
	SAMLProxy    bool        `json:"saml_proxy,omitempty"`
	SAMLConfig   *SAMLConfig `json:"saml_config,omitempty"`
}

// OIDCClientConfig holds the runtime-configurable credentials and redirect URIs
// for a registered web (confidential) client. Multiple entries are supported in
// the dashboard; the first is the "primary" for banners and the native (PKCE) device client.
// Persisted in SQLite under oidc_web_clients. Flag values apply to the first entry on startup.
type OIDCClientConfig struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RedirectURIs []string `json:"redirect_uris"`
}

func DefaultOIDCClientConfig() OIDCClientConfig {
	return OIDCClientConfig{
		ClientID:     "web",
		ClientSecret: "secret",
		RedirectURIs: []string{"http://localhost:9999/callback"},
	}
}

// OIDCConfig holds runtime-configurable settings for the OIDC IdP.
type OIDCConfig struct {
	// AccessTokenLifetime is the access token validity in seconds (default: 3600).
	AccessTokenLifetime int `json:"access_token_lifetime"`
	// RefreshTokenLifetime is the refresh token validity in seconds (default: 18000).
	RefreshTokenLifetime int `json:"refresh_token_lifetime"`
	// AlwaysIssueRefreshToken forces offline_access into every auth request so a
	// refresh token is always returned, even when the client did not request it.
	AlwaysIssueRefreshToken bool `json:"always_issue_refresh_token"`
	// IDTokenIncludeUserinfoClaims controls whether profile/email/phone/address
	// claims are asserted directly into the id_token when an access_token is also
	// issued (OIDC Core 5.4 makes this optional - a client can instead be forced
	// to fetch them from /userinfo). Default true matches what most real-world
	// IdPs do in practice (include everything requested); set false to test
	// whether the SP under test correctly falls back to /userinfo when the IdP
	// withholds these claims from the id_token itself.
	IDTokenIncludeUserinfoClaims bool `json:"id_token_include_userinfo_claims"`
}

func DefaultOIDCConfig() OIDCConfig {
	return OIDCConfig{
		AccessTokenLifetime:          3600,
		RefreshTokenLifetime:         18000,
		AlwaysIssueRefreshToken:      true,
		IDTokenIncludeUserinfoClaims: true,
	}
}
