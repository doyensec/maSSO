package main

// Manual verifier: paste a signed JWT (OIDC) or SAML Response from maSSO and have
// the SP verify it against the *configured IdP's* public key — JWKS for OIDC, the
// metadata signing certificate for SAML. A credential signed by the other IdP
// fails, which is exactly what these endpoints let you prove by hand.

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// verifyRequest is the JSON body for both manual verifier endpoints.
type verifyRequest struct {
	IdP  string `json:"idp"`  // "a" or "b" — whose public key to verify against
	Data string `json:"data"` // pasted JWT, or SAML Response (base64 or raw XML)
}

func writeVerifyError(w http.ResponseWriter, msg string) {
	json.NewEncoder(w).Encode(map[string]any{
		"ok":     false,
		"checks": []ValidationCheck{{Name: "Error", Passed: false, Detail: msg}},
	})
}

// ─── JWT verifier ────────────────────────────────────────────────────────────

func verifyJWTHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeVerifyError(w, "invalid request body")
		return
	}
	idp, ok := getIdP(req.IdP)
	if !ok {
		writeVerifyError(w, "unknown idp")
		return
	}
	token := strings.TrimSpace(req.Data)
	if token == "" {
		writeVerifyError(w, "paste a JWT to verify")
		return
	}
	disc, _, err := fetchDiscovery(idp)
	if err != nil {
		writeVerifyError(w, fmt.Sprintf("cannot reach %s OIDC discovery: %v", idp.Name, err))
		return
	}
	jwks, _, err := fetchJWKS(disc)
	if err != nil {
		writeVerifyError(w, "JWKS fetch failed: "+err.Error())
		return
	}
	claims, checks := verifyPastedJWT(token, jwks, disc.Issuer)
	json.NewEncoder(w).Encode(map[string]any{
		"ok":      allPassed(checks),
		"checks":  checks,
		"decoded": prettyJSONMap(claims),
		"idp":     idp.Name,
		"issuer":  disc.Issuer,
	})
}

// verifyPastedJWT verifies a manually-pasted JWT against the given IdP's JWKS:
// RS256 signature, issuer, and expiry. Audience is reported for context but not
// failed, since a pasted token may be for any client and there is no session
// nonce to compare against.
func verifyPastedJWT(idToken string, jwks *JWKS, expIssuer string) (map[string]any, []ValidationCheck) {
	var checks []ValidationCheck
	pass := func(n, d string) { checks = append(checks, ValidationCheck{n, true, d}) }
	fail := func(n, d string) { checks = append(checks, ValidationCheck{n, false, d}) }

	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		fail("JWT Format", fmt.Sprintf("expected 3 parts, got %d", len(parts)))
		return nil, checks
	}
	pass("JWT Format", "3-part compact JWT")

	headerB, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var header map[string]any
	json.Unmarshal(headerB, &header)
	kid, _ := header["kid"].(string)
	alg, _ := header["alg"].(string)
	if alg != "RS256" {
		fail("Algorithm", "expected RS256, got "+alg)
		return nil, checks
	}
	pass("Algorithm", "RS256")

	var key *JWK
	for i := range jwks.Keys {
		if jwks.Keys[i].Kid == kid {
			key = &jwks.Keys[i]
			break
		}
	}
	if key == nil {
		fail("Key Lookup", fmt.Sprintf("no key kid=%q in this IdP's JWKS (is the token from the other IdP?)", kid))
		return nil, checks
	}
	pass("Key Lookup", "kid="+kid+" found in this IdP's JWKS")

	pub, err := parseRSAPublicKey(*key)
	if err != nil {
		fail("Key Parse", err.Error())
		return nil, checks
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		fail("Signature", "RS256 verification FAILED against this IdP's key: "+err.Error())
	} else {
		pass("Signature", "RS256 signature valid — signed by this IdP's key")
	}

	payloadB, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payloadB, &claims); err != nil {
		fail("Payload Parse", err.Error())
		return nil, checks
	}
	if iss, _ := claims["iss"].(string); iss != expIssuer {
		fail("Issuer (iss)", fmt.Sprintf("got %q, expected %q", iss, expIssuer))
	} else {
		pass("Issuer (iss)", iss)
	}
	if exp, ok := claims["exp"].(float64); !ok {
		fail("Expiry (exp)", "missing")
	} else if time.Unix(int64(exp), 0).Before(time.Now()) {
		fail("Expiry (exp)", "token expired at "+time.Unix(int64(exp), 0).Format(time.RFC3339))
	} else {
		pass("Expiry (exp)", "valid until "+time.Unix(int64(exp), 0).Format(time.RFC3339))
	}
	if aud := claims["aud"]; aud != nil {
		pass("Audience (aud)", fmt.Sprintf("%v (informational)", aud))
	}
	return claims, checks
}

func prettyJSONMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return string(b)
}

// ─── SAML verifier ───────────────────────────────────────────────────────────

func verifySAMLHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeVerifyError(w, "invalid request body")
		return
	}
	idp, ok := getIdP(req.IdP)
	if !ok {
		writeVerifyError(w, "unknown idp")
		return
	}
	rawXML, err := normalizeSAMLInput(req.Data)
	if err != nil {
		writeVerifyError(w, err.Error())
		return
	}

	// Structural checks (status, issuer, NameID, conditions, attributes). In
	// verify mode the request-specific InResponseTo/Destination are informational.
	nameID, issuer, attrs, checks := parseSAMLResponse(rawXML, "", true)

	// Cryptographic signature check against the IdP's published signing cert.
	certs, certErr := fetchIdPSigningCerts(idp)
	if certErr != nil {
		checks = append(checks, ValidationCheck{"Signature (crypto)", false,
			"could not load " + idp.Name + " signing cert from metadata: " + certErr.Error()})
	} else {
		checks = append(checks, verifySAMLSignature(rawXML, certs)...)
	}

	json.NewEncoder(w).Encode(map[string]any{
		"ok":      allPassed(checks),
		"checks":  checks,
		"decoded": rawXML,
		"attrs":   attrs,
		"name_id": nameID,
		"issuer":  issuer,
		"idp":     idp.Name,
	})
}

// normalizeSAMLInput accepts a raw SAML XML string or a base64-encoded
// SAMLResponse (as produced by maSSO's SAML signer / posted to an ACS) and
// returns the XML.
func normalizeSAMLInput(data string) (string, error) {
	s := strings.TrimSpace(data)
	if s == "" {
		return "", fmt.Errorf("paste a SAML Response (base64 or XML) to verify")
	}
	if strings.HasPrefix(s, "<") {
		return s, nil
	}
	if dec, err := base64.StdEncoding.DecodeString(s); err == nil && strings.Contains(string(dec), "<") {
		return string(dec), nil
	}
	if dec, err := base64.RawStdEncoding.DecodeString(s); err == nil && strings.Contains(string(dec), "<") {
		return string(dec), nil
	}
	return "", fmt.Errorf("input is neither XML nor base64-encoded SAML")
}

func fetchIdPSigningCerts(idp IdP) ([]*x509.Certificate, error) {
	resp, err := httpClient.Get(idp.metaURL())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return extractIdPCerts(string(body))
}

// extractIdPCerts pulls the signing X509 certificate(s) out of SAML IdP metadata.
func extractIdPCerts(metadataXML string) ([]*x509.Certificate, error) {
	type keyDescriptor struct {
		Use  string `xml:"use,attr"`
		Cert string `xml:"KeyInfo>X509Data>X509Certificate"`
	}
	var md struct {
		KeyDescriptors []keyDescriptor `xml:"IDPSSODescriptor>KeyDescriptor"`
	}
	if err := xml.Unmarshal([]byte(metadataXML), &md); err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, kd := range md.KeyDescriptors {
		if kd.Use != "" && kd.Use != "signing" {
			continue // skip encryption-only keys
		}
		raw := strings.Join(strings.Fields(kd.Cert), "") // strip whitespace/newlines
		if raw == "" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			continue
		}
		if c, err := x509.ParseCertificate(der); err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no signing certificate found in metadata")
	}
	return certs, nil
}

// verifySAMLSignature validates every enveloped XML signature in the document
// (Response and/or Assertion) against the IdP's published certificate(s).
func verifySAMLSignature(rawXML string, certs []*x509.Certificate) []ValidationCheck {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(rawXML); err != nil {
		return []ValidationCheck{{"Signature (crypto)", false, "XML parse: " + err.Error()}}
	}
	signed := signedElements(doc.Root())
	if len(signed) == 0 {
		return []ValidationCheck{{"Signature (crypto)", false, "no enveloped XML Signature element found (unsigned)"}}
	}

	store := dsig.MemoryX509CertificateStore{Roots: certs}
	ctx := dsig.NewDefaultValidationContext(&store)
	ctx.IdAttribute = "ID" // SAML uses ID, not the goxmldsig default "Id"

	var checks []ValidationCheck
	for _, el := range signed {
		if _, err := ctx.Validate(el); err != nil {
			checks = append(checks, ValidationCheck{"Signature: " + el.Tag, false,
				"verification against IdP cert FAILED: " + err.Error()})
		} else {
			checks = append(checks, ValidationCheck{"Signature: " + el.Tag, true,
				"cryptographically valid — signed by the configured IdP's key"})
		}
	}
	return checks
}

// signedElements returns every element that has a direct-child <Signature>.
func signedElements(root *etree.Element) []*etree.Element {
	var out []*etree.Element
	var walk func(*etree.Element)
	walk = func(e *etree.Element) {
		for _, c := range e.ChildElements() {
			if c.Tag == "Signature" {
				out = append(out, e)
				break
			}
		}
		for _, c := range e.ChildElements() {
			walk(c)
		}
	}
	walk(root)
	return out
}
