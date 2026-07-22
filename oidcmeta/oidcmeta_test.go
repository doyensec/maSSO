package oidcmeta

import (
	"encoding/json"
	"testing"
)

func TestSelfCheckOAuthAS(t *testing.T) {
	t.Parallel()
	iss := "https://idp.example.test/"
	if err := SelfCheckOAuthAS(iss); err != nil {
		t.Fatal(err)
	}
}

// minimalDiscovery mirrors zitadel CreateDiscoveryConfig core URL fields for the same path layout.
func minimalDiscovery(issuer string) []byte {
	e := NewEndpoints(issuer)
	aux := OAuthAuthorizationServer(issuer)
	// zitadel discovery for our Config uses the same URL strings; scopes/auth must match.
	disc := map[string]any{
		"issuer":                                e.Issuer,
		"authorization_endpoint":                e.AuthorizationEndpoint,
		"token_endpoint":                        e.TokenEndpoint,
		"userinfo_endpoint":                     e.UserInfoEndpoint,
		"jwks_uri":                              e.JWKSURI,
		"introspection_endpoint":                e.IntrospectionEndpoint,
		"revocation_endpoint":                   e.RevocationEndpoint,
		"end_session_endpoint":                  e.EndSessionEndpoint,
		"device_authorization_endpoint":         e.DeviceAuthEndpoint,
		"scopes_supported":                      toIface(aux["scopes_supported"].([]string)),
		"token_endpoint_auth_methods_supported": toIface(aux["token_endpoint_auth_methods_supported"].([]string)),
	}
	b, _ := json.Marshal(disc)
	return b
}

func toIface(s []string) []any {
	o := make([]any, len(s))
	for i, x := range s {
		o[i] = x
	}
	return o
}

func TestCompareAuxiliaryToOpenID(t *testing.T) {
	t.Parallel()
	iss := "https://idp.example.test/"
	if err := CompareAuxiliaryToOpenIDConfiguration(iss, minimalDiscovery(iss)); err != nil {
		t.Fatal(err)
	}
}

func TestNewEndpoints_RevocationPath(t *testing.T) {
	t.Parallel()
	e := NewEndpoints("http://127.0.0.1:8081/")
	if e.RevocationEndpoint != "http://127.0.0.1:8081/revoke" {
		t.Fatalf("revocation: %q (want .../revoke, not .../oauth/revoke)", e.RevocationEndpoint)
	}
}
