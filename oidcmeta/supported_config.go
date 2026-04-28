package oidcmeta

import oidc "github.com/zitadel/oidc/v3/pkg/oidc"

// OPConfigSupportedScopes is passed to [op.Config.SupportedScopes] so OpenID
// discovery lists the same scopes as optional OAuth 2.0 / AS metadata.
func OPConfigSupportedScopes() []string {
	return []string{
		oidc.ScopeOpenID,
		oidc.ScopeProfile,
		oidc.ScopeEmail,
		oidc.ScopePhone,
		oidc.ScopeAddress,
		"groups",
		oidc.ScopeOfflineAccess,
		ScopeCustom,
	}
}

// PublicAuthorizationServerScopeStrings returns scopes for RFC 8414
// (subset may omit address/phone for "resource" style docs).
func PublicAuthorizationServerScopeStrings() []string { return OPConfigSupportedScopes() }

// GrantTypeStrings for OAuth AS / alignment with [op.GrantTypes] for our main.go op.Config
// (refresh, client credentials, device, token exchange, jwt-bearer, implicit in library defaults).
func GrantTypeStrings() []string {
	// Must stay in sync with [op.GrantTypes] for *Provider with our Config flags.
	return []string{
		string(oidc.GrantTypeCode),
		string(oidc.GrantTypeImplicit),
		string(oidc.GrantTypeRefreshToken),
		string(oidc.GrantTypeClientCredentials),
		string(oidc.GrantTypeTokenExchange),
		string(oidc.GrantTypeBearer),
		string(oidc.GrantTypeDeviceCode),
	}
}

// ResponseTypeStrings for OAuth AS; matches [op.ResponseTypes].
func ResponseTypeStrings() []string {
	return []string{
		string(oidc.ResponseTypeCode),
		string(oidc.ResponseTypeIDTokenOnly),
		string(oidc.ResponseTypeIDToken),
	}
}

// TokenEndpointAuthMethodStrings matches [op.AuthMethodsTokenEndpoint] when
// AuthMethodPost and AuthMethodPrivateKeyJWT are enabled (main.go).
func TokenEndpointAuthMethodStrings() []string {
	// [op.discovery] AuthMethodsTokenEndpoint: none, basic, +post if +private_key_jwt
	return []string{
		string(oidc.AuthMethodNone),
		string(oidc.AuthMethodBasic),
		string(oidc.AuthMethodPost),
		string(oidc.AuthMethodPrivateKeyJWT),
	}
}
