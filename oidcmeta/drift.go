package oidcmeta

import (
	"encoding/json"
	"fmt"
	"maps"
)

// SelfCheckOAuthAS verifies that OAuth AS metadata built from the issuer is
// internally consistent (URLs match [NewEndpoints]).
func SelfCheckOAuthAS(issuer string) error {
	e := NewEndpoints(issuer)
	aux := OAuthAuthorizationServer(issuer)
	checks := map[string]struct{ got, want string }{
		"issuer":                                {aux["issuer"].(string), e.Issuer},
		"authorization_endpoint":                {aux["authorization_endpoint"].(string), e.AuthorizationEndpoint},
		"token_endpoint":                        {aux["token_endpoint"].(string), e.TokenEndpoint},
		"userinfo_endpoint":                     {aux["userinfo_endpoint"].(string), e.UserInfoEndpoint},
		"jwks_uri":                              {aux["jwks_uri"].(string), e.JWKSURI},
		"registration_endpoint":                 {aux["registration_endpoint"].(string), e.RegistrationEndpoint},
		"revocation_endpoint":                   {aux["revocation_endpoint"].(string), e.RevocationEndpoint},
		"introspection_endpoint":                {aux["introspection_endpoint"].(string), e.IntrospectionEndpoint},
		"end_session_endpoint":                  {aux["end_session_endpoint"].(string), e.EndSessionEndpoint},
		"device_authorization_endpoint":         {aux["device_authorization_endpoint"].(string), e.DeviceAuthEndpoint},
		"pushed_authorization_request_endpoint": {aux["pushed_authorization_request_endpoint"].(string), e.PAREndpoint},
	}
	for name, c := range checks {
		if c.got != c.want {
			return fmt.Errorf("OAuth AS %s: got %q want %q", name, c.got, c.want)
		}
	}
	return nil
}

// CompareAuxiliaryToOpenIDConfiguration checks that string URL fields in the
// optional OAuth 2.0 AS document match the OpenID Connect discovery document
// for the same deployment. It is strict for endpoints that appear in both.
func CompareAuxiliaryToOpenIDConfiguration(issuer string, openIDConfigurationJSON []byte) error {
	if err := SelfCheckOAuthAS(issuer); err != nil {
		return err
	}
	aux := OAuthAuthorizationServer(issuer)
	var disc map[string]any
	if err := json.Unmarshal(openIDConfigurationJSON, &disc); err != nil {
		return fmt.Errorf("parse openid-configuration: %w", err)
	}
	keys := []string{
		"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
		"jwks_uri", "introspection_endpoint", "revocation_endpoint", "end_session_endpoint",
		"device_authorization_endpoint",
	}
	for _, k := range keys {
		dv, dok := disc[k].(string)
		av, aok := aux[k].(string)
		if !dok {
			continue
		}
		if !aok {
			return fmt.Errorf("auxiliary AS missing %q (present in openid-configuration)", k)
		}
		if dv != av {
			return fmt.Errorf("field %q: openid %q != auxiliary %q", k, dv, av)
		}
	}
	// Scopes: every scope we advertise in AS must appear in openid discovery.
	auxNames := aux["scopes_supported"].([]string)
	discList, _ := disc["scopes_supported"].([]any)
	seen := map[string]bool{}
	for _, v := range discList {
		if s, ok := v.(string); ok {
			seen[s] = true
		}
	}
	for _, s := range auxNames {
		if s != "" && !seen[s] {
			return fmt.Errorf("auxiliary AS lists scope %q not in openid scopes_supported", s)
		}
	}
	// Token endpoint auth methods: must match as sets.
	auxAM := aux["token_endpoint_auth_methods_supported"].([]string)
	discAM, _ := disc["token_endpoint_auth_methods_supported"].([]any)
	var dstr []string
	for _, v := range discAM {
		if s, ok := v.(string); ok {
			dstr = append(dstr, s)
		}
	}
	if len(dstr) > 0 {
		if !maps.Equal(stringSet(auxAM), stringSet(dstr)) {
			return fmt.Errorf("token_endpoint_auth_methods_supported: openid %v != auxiliary %v", dstr, auxAM)
		}
	}
	return nil
}

func stringSet(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		if s != "" {
			m[s] = true
		}
	}
	return m
}
