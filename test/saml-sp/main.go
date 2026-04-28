package main

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	spPort     string
	idpIssuer  string
	idpSSOURL  string
	idpMetaURL string
	spEntityID string
	acsURL     string
)

type FlowStep struct {
	Timestamp  string `json:"timestamp"`
	Step       string `json:"step"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ReqBody    string `json:"req_body,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Response   string `json:"response,omitempty"`
}

type Session struct {
	ID            string
	RequestID     string
	Authenticated bool
	AuthTime      string
	NameID        string
	Issuer        string
	Attributes    map[string]string
	RawResponse   string
	RawMetadata   string
	Checks        []ValidationCheck
	FlowLog       []FlowStep
}

type ValidationCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

var (
	sessions sync.Map
	logger   *slog.Logger
)

func main() {
	idpFlag := flag.String("idp", defaultMASSOBase("http://localhost:8081"), "MASSO IdP base URL (no path; e.g. https://x.trycloudflare.com for Cloudflare Quick Tunnel). Default: MASSO_IDP or MASSO_ISSUER, else localhost")
	portFlag := flag.String("port", "4000", "Port for the SP test client")
	flag.Parse()

	idpBase := strings.TrimRight(*idpFlag, "/")
	spPort = *portFlag
	idpIssuer = idpBase + "/"
	idpSSOURL = idpBase + "/saml/sso"
	idpMetaURL = idpBase + "/metadata"
	spEntityID = "http://localhost:" + spPort
	acsURL = "http://localhost:" + spPort + "/saml/acs"

	logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

	mux := http.NewServeMux()
	mux.HandleFunc("/", homeHandler)
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/saml/acs", acsHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("/api/session", sessionAPIHandler)
	mux.HandleFunc("/api/metadata", metadataAPIHandler)
	mux.HandleFunc("/api/config", configAPIHandler)

	logger.Info("SAML SP test client", "addr", "http://localhost:"+spPort, "idp", idpBase)
	log.Fatal(http.ListenAndServe(":"+spPort, mux))
}

func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func homeHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, "ui.html")
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	sess := &Session{
		ID:        randomID(32),
		RequestID: "_" + randomID(16),
	}

	// Fetch IdP metadata for the flow log
	metaResp, err := http.Get(idpMetaURL)
	var rawMeta string
	if err == nil {
		defer metaResp.Body.Close()
		b, _ := io.ReadAll(metaResp.Body)
		rawMeta = string(b)
	}
	sess.RawMetadata = rawMeta
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp:  time.Now().Format(time.RFC3339),
		Step:       "IdP Metadata Fetch",
		Method:     "GET",
		URL:        idpMetaURL,
		StatusCode: metaResp.StatusCode,
		Response:   rawMeta,
	})

	// Build AuthnRequest
	authnReq := buildAuthnRequest(sess.RequestID)
	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "AuthnRequest Generation",
		Method:    "XML",
		Response:  authnReq,
	})

	// Deflate + Base64 encode for HTTP-Redirect binding
	var buf bytes.Buffer
	w2, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w2.Write([]byte(authnReq))
	w2.Close()
	encoded := base64.StdEncoding.EncodeToString(buf.Bytes())

	redirectURL := idpSSOURL + "?" + url.Values{
		"SAMLRequest": {encoded},
		"RelayState":  {"test-relay-state"},
	}.Encode()

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "SSO Redirect (HTTP-Redirect Binding)",
		Method:    "GET (redirect)",
		URL:       redirectURL,
	})

	sessions.Store(sess.ID, sess)
	http.SetCookie(w, &http.Cookie{
		Name: "saml_sp_sid", Value: sess.ID,
		Path: "/", HttpOnly: true, MaxAge: 3600,
	})

	logger.Info("Redirecting to IdP SSO", "url", idpSSOURL)
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func acsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "ACS expects POST", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()

	samlResponse := r.FormValue("SAMLResponse")
	relayState := r.FormValue("RelayState")

	if samlResponse == "" {
		http.Error(w, "No SAMLResponse in POST", http.StatusBadRequest)
		return
	}

	// Decode base64
	decoded, err := base64.StdEncoding.DecodeString(samlResponse)
	if err != nil {
		http.Error(w, "Failed to decode SAMLResponse: "+err.Error(), http.StatusBadRequest)
		return
	}
	rawXML := string(decoded)

	cookie, err := r.Cookie("saml_sp_sid")
	var sess *Session
	if err == nil {
		if v, ok := sessions.Load(cookie.Value); ok {
			sess = v.(*Session)
		}
	}
	if sess == nil {
		sess = &Session{ID: randomID(32)}
		sessions.Store(sess.ID, sess)
		http.SetCookie(w, &http.Cookie{
			Name: "saml_sp_sid", Value: sess.ID,
			Path: "/", HttpOnly: true, MaxAge: 3600,
		})
	}

	sess.RawResponse = rawXML

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "ACS POST Received",
		Method:    "POST",
		URL:       acsURL,
		ReqBody:   fmt.Sprintf("SAMLResponse=[%d bytes base64]\nRelayState=%s", len(samlResponse), relayState),
		Response:  rawXML,
	})

	// Parse the SAML Response
	nameID, issuer, attrs, checks := parseSAMLResponse(rawXML, sess.RequestID)

	sess.NameID = nameID
	sess.Issuer = issuer
	sess.Attributes = attrs
	sess.Checks = checks
	sess.Authenticated = true
	sess.AuthTime = time.Now().Format(time.RFC3339)

	sess.FlowLog = append(sess.FlowLog, FlowStep{
		Timestamp: time.Now().Format(time.RFC3339),
		Step:      "SAML Response Validation",
		Method:    fmt.Sprintf("%d checks", len(checks)),
		Response:  formatChecks(checks),
	})

	logger.Info("SAML authentication complete", "nameID", nameID, "issuer", issuer, "attrs", len(attrs))
	http.Redirect(w, r, "/", http.StatusFound)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("saml_sp_sid"); err == nil {
		sessions.Delete(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "saml_sp_sid", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusFound)
}

func sessionAPIHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("saml_sp_sid")
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.Write([]byte(`{"authenticated":false}`))
		return
	}
	v, ok := sessions.Load(cookie.Value)
	if !ok {
		w.Write([]byte(`{"authenticated":false}`))
		return
	}
	sess := v.(*Session)
	if !sess.Authenticated {
		w.Write([]byte(`{"authenticated":false}`))
		return
	}

	attrs := "{"
	first := true
	for k, val := range sess.Attributes {
		if !first {
			attrs += ","
		}
		attrs += fmt.Sprintf("%q:%q", k, val)
		first = false
	}
	attrs += "}"

	checks := "["
	for i, c := range sess.Checks {
		if i > 0 {
			checks += ","
		}
		checks += fmt.Sprintf(`{"name":%q,"passed":%t,"detail":%q}`, c.Name, c.Passed, c.Detail)
	}
	checks += "]"

	flowLog := "["
	for i, f := range sess.FlowLog {
		if i > 0 {
			flowLog += ","
		}
		flowLog += fmt.Sprintf(`{"timestamp":%q,"step":%q,"method":%q,"url":%q,"req_body":%q,"status_code":%d,"response":%q}`,
			f.Timestamp, f.Step, f.Method, f.URL, f.ReqBody, f.StatusCode, f.Response)
	}
	flowLog += "]"

	fmt.Fprintf(w, `{"authenticated":true,"auth_time":%q,"name_id":%q,"issuer":%q,"attributes":%s,"checks":%s,"raw_response":%q,"raw_metadata":%q,"flow_log":%s}`,
		sess.AuthTime, sess.NameID, sess.Issuer, attrs, checks, sess.RawResponse, sess.RawMetadata, flowLog)
}

func configAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"idp_base":%q,"sp_entity_id":%q,"acs_url":%q}`, idpIssuer, spEntityID, acsURL)
}

func metadataAPIHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(idpMetaURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/xml")
	io.Copy(w, resp.Body)
}

// ─────────────────────────────────────────────────────────────────────────────
// SAML AuthnRequest builder
// ─────────────────────────────────────────────────────────────────────────────

func buildAuthnRequest(id string) string {
	return fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
  ID="%s"
  Version="2.0"
  IssueInstant="%s"
  Destination="%s"
  AssertionConsumerServiceURL="%s"
  ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>%s</saml:Issuer>
  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>
</samlp:AuthnRequest>`, id, time.Now().UTC().Format("2006-01-02T15:04:05Z"), idpSSOURL, acsURL, spEntityID)
}

// ─────────────────────────────────────────────────────────────────────────────
// SAML Response parser
// ─────────────────────────────────────────────────────────────────────────────

type samlResponse struct {
	XMLName      xml.Name      `xml:"Response"`
	ID           string        `xml:"ID,attr"`
	InResponseTo string        `xml:"InResponseTo,attr"`
	Destination  string        `xml:"Destination,attr"`
	Issuer       samlIssuer    `xml:"Issuer"`
	Status       samlStatus    `xml:"Status"`
	Assertions   []samlAssert  `xml:"Assertion"`
}

type samlIssuer struct {
	Value string `xml:",chardata"`
}

type samlStatus struct {
	Code samlStatusCode `xml:"StatusCode"`
}

type samlStatusCode struct {
	Value string `xml:"Value,attr"`
}

type samlAssert struct {
	ID        string          `xml:"ID,attr"`
	Issuer    samlIssuer      `xml:"Issuer"`
	Subject   samlSubject     `xml:"Subject"`
	Conditions samlConditions `xml:"Conditions"`
	Statements []samlAttrStmt `xml:"AttributeStatement"`
	AuthnStmt  []samlAuthnStmt `xml:"AuthnStatement"`
	Signature  *xmlSignature  `xml:"Signature"`
}

type samlSubject struct {
	NameID samlNameID `xml:"NameID"`
}

type samlNameID struct {
	Format string `xml:"Format,attr"`
	Value  string `xml:",chardata"`
}

type samlConditions struct {
	NotBefore    string `xml:"NotBefore,attr"`
	NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
}

type samlAttrStmt struct {
	Attributes []samlAttr `xml:"Attribute"`
}

type samlAttr struct {
	Name   string          `xml:"Name,attr"`
	Values []samlAttrValue `xml:"AttributeValue"`
}

type samlAttrValue struct {
	Value string `xml:",chardata"`
}

type samlAuthnStmt struct {
	AuthnInstant string `xml:"AuthnInstant,attr"`
	SessionIndex string `xml:"SessionIndex,attr"`
}

type xmlSignature struct {
	XMLName xml.Name `xml:"Signature"`
}

func parseSAMLResponse(rawXML string, expectedInResponseTo string) (nameID, issuer string, attrs map[string]string, checks []ValidationCheck) {
	attrs = make(map[string]string)
	pass := func(name, detail string) {
		checks = append(checks, ValidationCheck{Name: name, Passed: true, Detail: detail})
	}
	fail := func(name, detail string) {
		checks = append(checks, ValidationCheck{Name: name, Passed: false, Detail: detail})
	}

	var resp samlResponse
	if err := xml.Unmarshal([]byte(rawXML), &resp); err != nil {
		fail("XML Parse", "Failed to parse SAML Response: "+err.Error())
		return
	}
	pass("XML Parse", "Valid SAML Response XML")

	// Status check
	if strings.HasSuffix(resp.Status.Code.Value, ":Success") {
		pass("Status", resp.Status.Code.Value)
	} else {
		fail("Status", "Non-success status: "+resp.Status.Code.Value)
	}

	// Issuer
	issuer = resp.Issuer.Value
	if issuer != "" {
		pass("Response Issuer", issuer)
	} else {
		fail("Response Issuer", "Missing Issuer in Response")
	}

	// InResponseTo
	if resp.InResponseTo != "" {
		if resp.InResponseTo == expectedInResponseTo {
			pass("InResponseTo", resp.InResponseTo)
		} else {
			fail("InResponseTo", fmt.Sprintf("got %q, expected %q", resp.InResponseTo, expectedInResponseTo))
		}
	}

	// Destination
	if resp.Destination != "" {
		if resp.Destination == acsURL {
			pass("Destination", resp.Destination)
		} else {
			fail("Destination", fmt.Sprintf("got %q, expected %q", resp.Destination, acsURL))
		}
	}

	// Assertions
	if len(resp.Assertions) == 0 {
		fail("Assertion", "No Assertion elements found")
		return
	}
	pass("Assertion Count", fmt.Sprintf("%d assertion(s)", len(resp.Assertions)))

	assertion := resp.Assertions[0]

	// Assertion Issuer
	if assertion.Issuer.Value != "" {
		pass("Assertion Issuer", assertion.Issuer.Value)
	}

	// NameID
	nameID = assertion.Subject.NameID.Value
	if nameID != "" {
		pass("NameID", fmt.Sprintf("%s (Format: %s)", nameID, assertion.Subject.NameID.Format))
	} else {
		fail("NameID", "Missing NameID in Subject")
	}

	// Signature presence
	if assertion.Signature != nil {
		pass("Assertion Signature", "Signature element present")
	} else {
		fail("Assertion Signature", "No Signature element in Assertion (unsigned)")
	}

	// Response-level signature
	if strings.Contains(rawXML, "<ds:Signature") || strings.Contains(rawXML, "<Signature") {
		pass("Signature Elements", "XML Signature(s) found in response")
	}

	// Conditions
	if assertion.Conditions.NotBefore != "" {
		pass("Conditions", fmt.Sprintf("NotBefore=%s NotOnOrAfter=%s", assertion.Conditions.NotBefore, assertion.Conditions.NotOnOrAfter))
	}

	// Attributes
	for _, stmt := range assertion.Statements {
		for _, attr := range stmt.Attributes {
			vals := make([]string, 0, len(attr.Values))
			for _, v := range attr.Values {
				vals = append(vals, v.Value)
			}
			attrs[attr.Name] = strings.Join(vals, ", ")
		}
	}
	if len(attrs) > 0 {
		pass("Attributes", fmt.Sprintf("%d attribute(s) received", len(attrs)))
	}

	// AuthnStatement
	for _, authn := range assertion.AuthnStmt {
		if authn.AuthnInstant != "" {
			pass("AuthnStatement", fmt.Sprintf("AuthnInstant=%s SessionIndex=%s", authn.AuthnInstant, authn.SessionIndex))
		}
	}

	return
}

func formatChecks(checks []ValidationCheck) string {
	var sb strings.Builder
	for _, c := range checks {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		sb.WriteString(fmt.Sprintf("[%s] %s: %s\n", status, c.Name, c.Detail))
	}
	return sb.String()
}

// defaultMASSOBase returns MASSO_IDP, MASSO_ISSUER, or fallback, without a trailing slash.
func defaultMASSOBase(fallback string) string {
	if s := strings.TrimSpace(os.Getenv("MASSO_IDP")); s != "" {
		return strings.TrimRight(s, "/")
	}
	if s := strings.TrimSpace(os.Getenv("MASSO_ISSUER")); s != "" {
		return strings.TrimRight(s, "/")
	}
	return strings.TrimRight(fallback, "/")
}
