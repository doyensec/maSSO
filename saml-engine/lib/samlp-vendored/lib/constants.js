module.exports.BINDINGS = {
  HTTP_POST:      'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
  HTTP_REDIRECT:  'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect'
};

module.exports.STATUS = {
  SUCCESS: 'urn:oasis:names:tc:SAML:2.0:status:Success',
  PARTIAL_LOGOUT: 'urn:oasis:names:tc:SAML:2.0:status:PartialLogout',
  RESPONDER: 'urn:oasis:names:tc:SAML:2.0:status:Responder'
};

module.exports.ELEMENTS = {
  LOGOUT_REQUEST: {
    PROP: 'SAMLRequest',
    SIGNATURE_VALIDATION_PATH : "//*[local-name(.)='LogoutRequest']/*[local-name(.)='Signature' and namespace-uri(.)='http://www.w3.org/2000/09/xmldsig#']",
    SIGNATURE_LOCATION_PATH : "//*[local-name(.)='LogoutRequest' and namespace-uri(.)='urn:oasis:names:tc:SAML:2.0:protocol']",
    ISSUER_PATH : "//*[local-name(.)='Issuer' and namespace-uri(.)='urn:oasis:names:tc:SAML:2.0:assertion']/text()",
    SESSION_INDEX_PATH: "//*[local-name(.)='SessionIndex' and namespace-uri(.)='urn:oasis:names:tc:SAML:2.0:protocol']/text()",
    NAME_ID: "//*[local-name(.)='NameID' and namespace-uri(.)='urn:oasis:names:tc:SAML:2.0:assertion']/text()"
  },
  LOGOUT_RESPONSE: {
    PROP: 'SAMLResponse',
    SIGNATURE_VALIDATION_PATH : "//*[local-name(.)='LogoutResponse']/*[local-name(.)='Signature' and namespace-uri(.)='http://www.w3.org/2000/09/xmldsig#']",
    SIGNATURE_LOCATION_PATH: "//*[local-name(.)='LogoutResponse' and namespace-uri(.)='urn:oasis:names:tc:SAML:2.0:protocol']"
  },
  RESPONSE: {
    PROP: 'SAMLResponse',
    SIGNATURE_LOCATION_PATH:  "//*[local-name(.)='Response' and namespace-uri(.)='urn:oasis:names:tc:SAML:2.0:protocol']"
  },
  AUTHN_REQUEST: {
    PROP: 'SAMLRequest',
    SIGNATURE_VALIDATION_PATH :"//*[local-name(.)='AuthnRequest']/*[local-name(.)='Signature' and namespace-uri(.)='http://www.w3.org/2000/09/xmldsig#']",
    AUTHN_CONTEXT_CLASS_REF_PATH : "//*[local-name(.)='AuthnContextClassRef']/text()"
  },
};

// rsa-sha512/sha512 were missing here: selecting "RSA-SHA512"/"SHA-512" in the
// dashboard's SAML Settings tab made this lookup return undefined, which
// SignedXml silently treats as "use the library default" (rsa-sha1/sha1) -
// downgrading a real SP-facing signature to the weakest, legacy algorithm with
// no error or warning. The URIs below match xml-crypto's own SignedXml.HashAlgorithms
// / SignatureAlgorithms registry (lib/xml-crypto/lib/signed-xml.js) exactly.
module.exports.ALGORITHMS = {
  SIGNATURE: {
    'rsa-sha256': 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    'rsa-sha512': 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
    'rsa-sha1':  'http://www.w3.org/2000/09/xmldsig#rsa-sha1'
  },
  DIGEST: {
    'sha256': 'http://www.w3.org/2001/04/xmlenc#sha256',
    'sha512': 'http://www.w3.org/2001/04/xmlenc#sha512',
    'sha1': 'http://www.w3.org/2000/09/xmldsig#sha1'
  }
};
