// Package oidcmeta holds a single source of truth for optional OAuth 2.0
// metadata documents and endpoint path constants so they match what
// zitadel/oidc serves at /.well-known/openid-configuration for the same issuer.
package oidcmeta

import "strings"

// Well-known path suffixes (relative to issuer, issuer must have trailing /).
const (
	PathOpenIDConfiguration = ".well-known/openid-configuration"
	PathAuthServerMetadata  = ".well-known/oauth-authorization-server"
	PathProtectedResource   = ".well-known/oauth-protected-resource"
	PathAuthorize           = "authorize"
	PathToken               = "oauth/token"
	PathUserInfo            = "userinfo"
	PathKeys                = "keys"
	PathRegister            = "register"
	PathIntrospect          = "oauth/introspect"
	// zitadel default revocation path (see [op.defaultRevocationEndpoint] = "revoke", not oauth/revoke)
	PathRevoke     = "revoke"
	PathDeviceAuth = "device_authorization"
	PathPAR        = "as/par"
	PathEndSession = "end_session"
)

// Endpoints for the IdP, all as absolute URLs (zitadel-style: issuer + path without double slash).
type Endpoints struct {
	Issuer                 string
	AuthorizationEndpoint  string
	TokenEndpoint          string
	UserInfoEndpoint       string
	JWKSURI                string
	RegistrationEndpoint   string
	RevocationEndpoint     string
	IntrospectionEndpoint  string
	EndSessionEndpoint     string
	DeviceAuthEndpoint     string
	PAREndpoint            string
	OpenIDConfigurationURL string
	AuthServerMetadataURL  string
	ProtectedResourceURL   string
}

// Issuer must use a trailing slash (e.g. https://idp.example/ ).
func NewEndpoints(issuer string) Endpoints {
	issuer = strings.TrimSpace(issuer)
	if issuer != "" && !strings.HasSuffix(issuer, "/") {
		issuer += "/"
	}
	j := func(path string) string { return issuer + path }
	return Endpoints{
		Issuer:                 issuer,
		AuthorizationEndpoint:  j(PathAuthorize),
		TokenEndpoint:          j(PathToken),
		UserInfoEndpoint:       j(PathUserInfo),
		JWKSURI:                j(PathKeys),
		RegistrationEndpoint:   j(PathRegister),
		RevocationEndpoint:     j(PathRevoke),
		IntrospectionEndpoint:  j(PathIntrospect),
		EndSessionEndpoint:     j(PathEndSession),
		DeviceAuthEndpoint:     j(PathDeviceAuth),
		PAREndpoint:            j(PathPAR),
		OpenIDConfigurationURL: issuer + PathOpenIDConfiguration,
		AuthServerMetadataURL:  issuer + PathAuthServerMetadata,
		ProtectedResourceURL:   issuer + PathProtectedResource,
	}
}

// ScopeCustom matches storage.CustomScope for the example extension scope.
const ScopeCustom = "custom_scope"

// ProtectedResourceScopes lists scopes relevant for protected-resource metadata.
func ProtectedResourceScopes() []string {
	return []string{"openid", "profile", "email", "phone", "address", "groups"}
}

func CodeChallengeMethodsSupported() []string {
	return []string{"S256"}
}

// OAuthAuthorizationServer returns RFC 8414 metadata aligned with the OpenID provider.
func OAuthAuthorizationServer(issuer string) map[string]any {
	e := NewEndpoints(issuer)
	return map[string]any{
		"issuer":                                e.Issuer,
		"authorization_endpoint":                e.AuthorizationEndpoint,
		"token_endpoint":                        e.TokenEndpoint,
		"userinfo_endpoint":                     e.UserInfoEndpoint,
		"jwks_uri":                              e.JWKSURI,
		"registration_endpoint":                 e.RegistrationEndpoint,
		"revocation_endpoint":                   e.RevocationEndpoint,
		"introspection_endpoint":                e.IntrospectionEndpoint,
		"end_session_endpoint":                  e.EndSessionEndpoint,
		"device_authorization_endpoint":         e.DeviceAuthEndpoint,
		"pushed_authorization_request_endpoint": e.PAREndpoint,
		"scopes_supported":                      PublicAuthorizationServerScopeStrings(),
		"response_types_supported":              ResponseTypeStrings(),
		"grant_types_supported":                 GrantTypeStrings(),
		"token_endpoint_auth_methods_supported": TokenEndpointAuthMethodStrings(),
		"code_challenge_methods_supported":      CodeChallengeMethodsSupported(),
	}
}

// OAuthProtectedResource returns protected-resource metadata (RFC 9728 style).
func OAuthProtectedResource(issuer string) map[string]any {
	e := NewEndpoints(issuer)
	return map[string]any{
		"resource":                 e.Issuer,
		"authorization_servers":    []string{e.Issuer},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         ProtectedResourceScopes(),
	}
}
