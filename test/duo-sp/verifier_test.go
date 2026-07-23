package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

// b64u is the JWT/JWK base64url encoding (no padding).
func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// mkJWK builds a JWK for an RSA public key under the given kid.
func mkJWK(kid string, pub *rsa.PublicKey) JWK {
	eBuf := big.NewInt(int64(pub.E)).Bytes()
	return JWK{Kty: "RSA", Kid: kid, N: b64u(pub.N.Bytes()), E: b64u(eBuf)}
}

// signJWT produces a compact RS256 JWT with the given kid, claims, and key.
func signJWT(t *testing.T, kid string, claims map[string]any, key *rsa.PrivateKey) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	pl, _ := json.Marshal(claims)
	signingInput := b64u(hdr) + "." + b64u(pl)
	h := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signingInput + "." + b64u(sig)
}

func TestVerifyPastedJWT_ValidAgainstOwnKey(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	iss := "http://localhost:8081/"
	jwt := signJWT(t, "kid-a", map[string]any{
		"iss": iss, "sub": "alice@example.com", "aud": "web",
		"exp": float64(time.Now().Add(time.Hour).Unix()),
	}, key)

	jwks := &JWKS{Keys: []JWK{mkJWK("kid-a", &key.PublicKey)}}
	_, checks := verifyPastedJWT(jwt, jwks, iss)

	if !allPassed(checks) {
		t.Fatalf("expected all checks to pass, got:\n%s", formatChecks(checks))
	}
}

func TestVerifyPastedJWT_FailsAgainstOtherIdPKey(t *testing.T) {
	keyA, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyB, _ := rsa.GenerateKey(rand.Reader, 2048) // "the other IdP"
	iss := "http://localhost:8081/"
	jwt := signJWT(t, "kid-a", map[string]any{
		"iss": iss, "exp": float64(time.Now().Add(time.Hour).Unix()),
	}, keyA)

	// IdP B publishes a different key under the SAME kid → signature must fail.
	jwksSameKid := &JWKS{Keys: []JWK{mkJWK("kid-a", &keyB.PublicKey)}}
	if _, checks := verifyPastedJWT(jwt, jwksSameKid, iss); allPassed(checks) {
		t.Errorf("expected signature failure when verifying against the other IdP's key")
	}

	// IdP B has no matching kid → key lookup must fail.
	jwksOtherKid := &JWKS{Keys: []JWK{mkJWK("kid-b", &keyB.PublicKey)}}
	if _, checks := verifyPastedJWT(jwt, jwksOtherKid, iss); allPassed(checks) {
		t.Errorf("expected key-lookup failure when kid is absent from the IdP's JWKS")
	}
}

func TestVerifyPastedJWT_ExpiredAndWrongIssuer(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := &JWKS{Keys: []JWK{mkJWK("k", &key.PublicKey)}}

	expired := signJWT(t, "k", map[string]any{
		"iss": "http://idp/", "exp": float64(time.Now().Add(-time.Hour).Unix()),
	}, key)
	if _, checks := verifyPastedJWT(expired, jwks, "http://idp/"); allPassed(checks) {
		t.Errorf("expected expiry failure")
	}

	wrongIss := signJWT(t, "k", map[string]any{
		"iss": "http://evil/", "exp": float64(time.Now().Add(time.Hour).Unix()),
	}, key)
	if _, checks := verifyPastedJWT(wrongIss, jwks, "http://idp/"); allPassed(checks) {
		t.Errorf("expected issuer mismatch failure")
	}
}

// mkSelfSignedCert returns a self-signed cert and its base64 DER (as embedded in
// SAML metadata).
func mkSelfSignedCert(t *testing.T, cn string) (*x509.Certificate, string) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, base64.StdEncoding.EncodeToString(der)
}

func TestExtractIdPCerts(t *testing.T) {
	_, b64 := mkSelfSignedCert(t, "MASSO SAML IdP")
	md := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">
	  <IDPSSODescriptor>
	    <KeyDescriptor use="signing">
	      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
	        <X509Data><X509Certificate>` + b64 + `</X509Certificate></X509Data>
	      </KeyInfo>
	    </KeyDescriptor>
	  </IDPSSODescriptor>
	</EntityDescriptor>`
	certs, err := extractIdPCerts(md)
	if err != nil {
		t.Fatalf("extractIdPCerts: %v", err)
	}
	if len(certs) != 1 || certs[0].Subject.CommonName != "MASSO SAML IdP" {
		t.Errorf("unexpected certs: %+v", certs)
	}

	if _, err := extractIdPCerts(`<EntityDescriptor/>`); err == nil {
		t.Errorf("expected error when metadata has no signing cert")
	}
}

func TestNormalizeSAMLInput(t *testing.T) {
	xmlDoc := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`
	// Raw XML passes through.
	if got, err := normalizeSAMLInput("  " + xmlDoc + "\n"); err != nil || got != xmlDoc {
		t.Errorf("raw XML: got %q err %v", got, err)
	}
	// base64 is decoded.
	enc := base64.StdEncoding.EncodeToString([]byte(xmlDoc))
	if got, err := normalizeSAMLInput(enc); err != nil || got != xmlDoc {
		t.Errorf("base64: got %q err %v", got, err)
	}
	// Garbage is rejected.
	if _, err := normalizeSAMLInput("not-xml-not-base64!!"); err == nil {
		t.Errorf("expected error for non-XML/non-base64 input")
	}
	if _, err := normalizeSAMLInput("   "); err == nil {
		t.Errorf("expected error for empty input")
	}
}
