// Package samlx holds small SAML 2.0 interop tests (metadata shape).
package samlx

import (
	"encoding/xml"
	"strings"
	"testing"
)

// Omitted XML namespaces / crypto for a smoke test that IdP metadata parses.
const sampleEntity = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.test/">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/saml/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>`

type entityDesc struct {
	XMLName  xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID string   `xml:"entityID,attr"`
}

func TestEntityDescriptorUnmarshal(t *testing.T) {
	t.Parallel()
	var e entityDesc
	if err := xml.NewDecoder(strings.NewReader(sampleEntity)).Decode(&e); err != nil {
		t.Fatal(err)
	}
	if e.EntityID != "https://idp.test/" {
		t.Fatalf("entityID: %q", e.EntityID)
	}
}
