'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const samlp = require('./lib/samlp-vendored');
const { DOMParser } = require('@xmldom/xmldom');
const format = require('xml-formatter');

const PORT = process.env.SAML_PORT || '7070';
const ISSUER = process.env.SAML_ISSUER || 'http://localhost:8081/';
const ACS_URL = process.env.SAML_ACS_URL || '';
const AUDIENCE = process.env.SAML_AUDIENCE || '';
const GO_INTERCEPT_URL = process.env.GO_INTERCEPT_URL || 'http://localhost:8081';
const PUBLIC_BASE = ISSUER.replace(/\/+$/, '');

// Signing cert/key paths are overridable so each duo-mode IdP instance can sign
// with its own distinct keypair (defaults to the bundled single-mode pair).
const CERT_PATH = process.env.SAML_CERT_PATH || path.join(__dirname, 'idp-public-cert.pem');
const KEY_PATH = process.env.SAML_KEY_PATH || path.join(__dirname, 'idp-private-key.pem');
const cert = fs.readFileSync(CERT_PATH);
const key = fs.readFileSync(KEY_PATH);

const app = express();

// Go reverse-proxies browser traffic to this process; Cloudflare terminates TLS upstream.
// Without this, req.secure is false, session cookies can misbehave, and SAML replay state is lost.
app.set('trust proxy', 1);

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(session({
  secret: process.env.SESSION_SECRET || require('crypto').randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: true,
}));

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

function goPost(urlPath, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlPath, GO_INTERCEPT_URL);
    const data = JSON.stringify(body);
    const req = http.request({
      hostname: u.hostname, port: u.port, path: u.pathname,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
    }, (res) => {
      let chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
        catch (e) { resolve({}); }
      });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function goGet(urlPath) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlPath, GO_INTERCEPT_URL);
    http.get({ hostname: u.hostname, port: u.port, path: u.pathname }, (res) => {
      let chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
        catch (e) { resolve(null); }
      });
    }).on('error', reject);
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// "Before Sign" async interception hook
// ─────────────────────────────────────────────────────────────────────────────

function interceptBeforeSign(doc, callback) {
  const xmlStr = doc.toString();

  goPost('/internal/intercept-before-sign', {
    request_id: 'saml-' + Date.now(),
    xml: xmlStr,
  }).then((result) => {
    if (result && result.xml && result.xml !== xmlStr) {
      const parser = new DOMParser();
      const newDoc = parser.parseFromString(result.xml, 'text/xml');
      callback(null, newDoc);
    } else {
      callback(null, doc);
    }
  }).catch((err) => {
    console.error('[saml-engine] intercept-before-sign error:', err.message);
    callback(null, doc);
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// IdP options
// ─────────────────────────────────────────────────────────────────────────────

// Custom profile mapper with metadata for samlp.metadata()
function MaliciousProfileMapper(user) {
  if (!(this instanceof MaliciousProfileMapper)) return new MaliciousProfileMapper(user);
  this.user = user;
}

// Metadata is now handled dynamically per-instance in the constructor or via getter
MaliciousProfileMapper.prototype.metadata = []; 

function getProp(obj, path) {
  if (!obj || !path) return undefined;
  return path.split('.').reduce((prev, curr) => prev && prev[curr], obj);
}

MaliciousProfileMapper.prototype.getClaims = function () {
  const u = this.user;
  const config = this.samlConfig || {};
  const mappings = config.mappings || [];

  // Dynamically update metadata for this instance so samlp knows the NameFormats
  this.metadata = mappings.map(m => ({
    id: m.saml_name,
    optional: true,
    nameFormat: m.format || 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic'
  }));

  // Per-mapping NameFormat overrides, keyed by the OUTPUT saml_name - saml20.js's
  // attribute-rendering loop otherwise falls back to its own heuristic based on
  // the attribute name string (URI-shaped -> "uri", else -> "basic"), completely
  // ignoring both this per-mapping "format" field and the global
  // "attribute_name_format" Settings dropdown. samlp.js reads this off the
  // profileMapper instance and forwards it alongside attributeNameFormat.
  this.attributeFormats = {};
  mappings.forEach(m => {
    if (m.format) this.attributeFormats[m.saml_name] = resolveAttrNameFormat(m.format);
  });

  const claims = {};

  if (mappings && mappings.length > 0) {
    mappings.forEach(m => {
      const val = getProp(u, m.user_field);
      if (val !== undefined) {
        // If it's an array, samlp expects it as is, but we ensure it's not stringified
        claims[m.saml_name] = val;
      }
    });
  } else {
    // Default legacy mappings.
    // The Go User struct's Extra map is flattened to the top level of the JSON object
    // (see User.MarshalJSON), so extra fields like "groups" live at u.groups, not u.extra.groups.
    if (u.email) claims['email'] = u.email;
    if (u.groups) {
      claims['groups'] = u.groups;
    } else if (u.is_admin) {
      claims['groups'] = ['admin'];
    }
    const knownKeys = new Set(['id','username','password','first_name','last_name','email',
      'email_verified','phone','phone_verified','preferred_language','is_admin']);
    Object.keys(u).forEach(k => { if (!knownKeys.has(k) && !claims[k]) claims[k] = u[k]; });
  }
  return claims;
};

MaliciousProfileMapper.prototype.getNameIdentifier = function () {
  const u = this.user;
  const config = this.samlConfig || {};
  const field = config.name_id_field || 'email';
  const format = config.name_id_format || 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

  return {
    nameIdentifier: getProp(u, field) || u.username || u.id,
    nameIdentifierFormat: format,
  };
};

// Build dynamic IdP options from the base config plus any per-request SAMLConfig overrides.
function buildIdpOptions(samlConfig) {
  const cfg = samlConfig || {};

  // Signing
  const signResponse  = cfg.sign_response  !== undefined ? cfg.sign_response  : true;
  const signAssertion = cfg.sign_assertion !== undefined ? cfg.sign_assertion : true;
  const digestAlg    = cfg.digest_algorithm    || 'sha256';
  const signatureAlg = cfg.signature_algorithm || 'rsa-sha256';
  const lifetime     = cfg.lifetime_in_seconds || 3600;

  // Attributes
  const includeAttrFmt = cfg.include_attribute_name_format !== undefined
    ? cfg.include_attribute_name_format : true;
  const attrFmt = cfg.attribute_name_format
    ? resolveAttrNameFormat(cfg.attribute_name_format)
    : 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic';

  // ACS / audience
  const acsUrl      = cfg.acs_url      || ACS_URL || undefined;
  const audience    = cfg.audience     || AUDIENCE || undefined;
  const recipient   = cfg.recipient    || acsUrl || undefined;
  const destination = cfg.destination  || acsUrl || undefined;

  const allowRequestAcs = cfg.allow_request_acs_url !== undefined
    ? cfg.allow_request_acs_url : true;

  const authnCtx = cfg.authn_context_class_ref
    || 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport';

  return {
    issuer: cfg.issuer_id || ISSUER,
    cert,
    key,
    audience,
    recipient,
    destination,
    acsUrl,
    allowRequestAcsUrl: allowRequestAcs,
    digestAlgorithm:    digestAlg,
    signatureAlgorithm: signatureAlg,
    signResponse,
    signAssertion,
    lifetimeInSeconds:  lifetime,
    includeAttributeNameFormat: includeAttrFmt,
    attributeNameFormat: attrFmt,
    authnContextClassRef: authnCtx,
    // samlp.js's auth() prioritizes opts.RelayState over whatever the SP itself
    // sent (see templates.form's RelayState field) - previously never set here,
    // so the override setting had no effect and the SP's own value always won.
    RelayState: cfg.relay_state || undefined,
    transformAssertion: interceptBeforeSign,
    postEndpointPath:       '/saml/sso',
    redirectEndpointPath:   '/saml/sso',
    logoutEndpointPaths:    { redirect: '/saml/slo', post: '/saml/slo' },
    sessionIndex: cfg.session_index || '_' + require('crypto').randomBytes(16).toString('hex'),

    // "Allow ACS URL from AuthnRequest" (allowRequestAcs): when no static acsUrl
    // is configured, read the SP's real AssertionConsumerServiceURL straight off
    // the incoming AuthnRequest instead of falling back to just the audience
    // (entityID) - the previous req.body._acsUrl fallback was dead code, since
    // nothing in the samlp/saml libraries ever sets that field, so this always
    // silently fell through to the entityID (no path) as the "dynamic" ACS.
    // destination/recipient were computed above from static config only (before
    // any request is seen), so they need the same dynamic value applied here -
    // getPostURL is invoked as opts.getPostURL(...), so `this` is the same opts
    // object getSamlResponse signs from; mutating it here is what makes the
    // signed Destination/Recipient match the ACS the SP will actually POST to.
    getPostURL: function (aud, samlRequestDom, req, callback) {
      let dynamicAcs;
      if (allowRequestAcs && samlRequestDom && samlRequestDom.documentElement) {
        dynamicAcs = samlRequestDom.documentElement.getAttribute('AssertionConsumerServiceURL') || undefined;
      }
      const url = acsUrl || dynamicAcs || aud || '';
      if (!cfg.destination) this.destination = url;
      if (!cfg.recipient) this.recipient = url;
      callback(null, url);
    },

    getLogoutURL: function (req, callback) {
      callback(null, PUBLIC_BASE + '/saml/slo');
    },

    getUserFromRequest: function (req) {
      return req.session && req.session.samlUser;
    },

    responseHandler: function (response, opts, req, res, next) {
      // Only tear down the session when we actually want the next SSO attempt to
      // require fresh credentials. Destroying it unconditionally (the original
      // behavior here) defeated force_authn: false's whole purpose - it let a
      // session be silently reused exactly once, then destroyed itself after that
      // one response, so every subsequent attempt looked identical to force_authn:
      // true even though the operator explicitly asked to allow reuse.
      return baseResponseHandler(response, opts, req, res, next, acsUrl, cfg.force_authn !== false);
    },

    profileMapper: function(user) {
      const mapper = new MaliciousProfileMapper(user);
      mapper.samlConfig = cfg;
      return mapper;
    },
  };
}

function resolveAttrNameFormat(fmt) {
  switch (fmt) {
    case 'basic':       return 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic';
    case 'uri':         return 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri';
    case 'unspecified': return 'urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified';
    default:            return fmt; // pass through if already a full URN
  }
}

const idpOptions = {
  issuer: ISSUER,
  cert: cert,
  key: key,
  audience: AUDIENCE || undefined,
  recipient: ACS_URL || undefined,
  destination: ACS_URL || undefined,
  acsUrl: ACS_URL || undefined,
  allowRequestAcsUrl: true,
  digestAlgorithm: 'sha256',
  signatureAlgorithm: 'rsa-sha256',
  signResponse: true,
  signAssertion: true,
  lifetimeInSeconds: 3600,
  includeAttributeNameFormat: true,
  attributeNameFormat: 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic',
  transformAssertion: interceptBeforeSign,
  postEndpointPath: '/saml/sso',
  redirectEndpointPath: '/saml/sso',
  logoutEndpointPaths: { redirect: '/saml/slo', post: '/saml/slo' },

  getPostURL: function (audience, samlRequestDom, req, callback) {
    // Spec: ACS URL from AuthnRequest > Configured ACS_URL > audience
    const url = ACS_URL || (req.body && req.body._acsUrl) || audience || '';
    callback(null, url);
  },

  getLogoutURL: function (req, callback) {
    callback(null, PUBLIC_BASE + '/saml/slo');
  },

  getUserFromRequest: function (req) {
    return req.session && req.session.samlUser;
  },

  responseHandler: function (response, opts, req, res, next) {
    return baseResponseHandler(response, opts, req, res, next, ACS_URL, true);
  },

  profileMapper: MaliciousProfileMapper,
};

function baseResponseHandler(response, opts, req, res, next, configuredAcsUrl, destroySession) {
  const xmlStr = response.toString();
  const b64 = Buffer.from(xmlStr).toString('base64');
  const relayState = opts.RelayState || (req.body || {}).RelayState || (req.query || {}).RelayState || '';
  const acsUrl = opts.postUrl || configuredAcsUrl || ACS_URL;

  console.log('[saml-engine] SAML Response generated for', acsUrl);
  console.log('[saml-engine] --- BEGIN SAML XML ---');
  console.log(xmlStr);
  console.log('[saml-engine] --- END SAML XML ---');

  let prettyXml = xmlStr;
  try { prettyXml = format(xmlStr, { indentation: '  ', collapseContent: true }); } catch (e) { }

  res.set('Content-Type', 'text/html');
  const form = `<!DOCTYPE html>
<html><body onload="document.forms[0].submit()">
<h3>Posting SAML Response to SP...</h3>
<form method="POST" action="${acsUrl}">
  <input type="hidden" name="SAMLResponse" value="${b64}">
  ${relayState ? `<input type="hidden" name="RelayState" value="${relayState}">` : ''}
  <noscript><button type="submit">Continue</button></noscript>
</form>
<details style="margin-top:20px;"><summary>Raw SAML Response (debug)</summary><pre>${prettyXml.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</pre></details>
</body></html>`;

  res.send(form);
  if (req.session && destroySession) {
    req.session.destroy();
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Direct signer endpoints (dashboard Signer tab)
// ─────────────────────────────────────────────────────────────────────────────

// sign-xml: sign a raw assertion XML the user has crafted/edited, wrap it in a
// SAMLResponse envelope and return xml + base64.
app.post('/sign-xml', function (req, res) {
  const assertionXml  = (req.body.assertion_xml  || '').trim();
  const acsUrl        = req.body.acs_url        || ACS_URL || '';
  const relayState    = req.body.relay_state    || '';
  const signResponse  = req.body.sign_response  !== false;
  const signAssertion = req.body.sign_assertion !== false;
  const digestAlg     = req.body.digest_algorithm    || 'sha256';
  const sigAlg        = req.body.signature_algorithm || 'rsa-sha256';
  const issuer        = req.body.issuer_id || ISSUER;

  if (!assertionXml) {
    return res.status(400).json({ error: 'assertion_xml is required' });
  }

  const SignedXml  = require('xml-crypto').SignedXml;
  const templates  = require('./lib/samlp-vendored/lib/templates');
  const samlUtils  = require('./lib/samlp-vendored/lib/utils');
  const constants  = require('./lib/samlp-vendored/lib/constants');
  const encoders   = require('./lib/samlp-vendored/lib/encoders');
  const samlXmlSign = require('./lib/saml-vendored/lib/xml/sign');

  const digestAlgUri = {
    'sha256': 'http://www.w3.org/2001/04/xmlenc#sha256',
    // xml-crypto registers sha512 under the xmlenc namespace, not xmldsig-more
    // (that namespace is for the *signature* algorithms below) - the previous
    // xmldsig-more URI here matched no entry in SignedXml.HashAlgorithms, so
    // signing with SHA-512 always failed with "hash algorithm ... is not supported".
    'sha512': 'http://www.w3.org/2001/04/xmlenc#sha512',
    'sha1':   'http://www.w3.org/2000/09/xmldsig#sha1',
  };
  const sigAlgUri = {
    'rsa-sha256': 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    'rsa-sha512': 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
    'rsa-sha1':   'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
  };

  try {
    let assertion = assertionXml;

    // Optionally sign the assertion element
    if (signAssertion) {
      const signFn = samlXmlSign.fromSignXmlOptions({
        key,
        cert,
        signatureAlgorithm: sigAlg,
        digestAlgorithm:    digestAlg,
        xpathToNodeBeforeSignature: "//*[local-name(.)='Issuer']",
      });
      assertion = signFn(assertionXml);
    }

    // Wrap in SAMLResponse envelope
    let samlResponse = templates.samlresponse({
      id:                '_' + samlUtils.generateUniqueID(),
      instant:           samlUtils.generateInstant(),
      destination:       acsUrl || undefined,
      inResponseTo:      undefined,
      issuer:            issuer,
      samlStatusCode:    constants.STATUS.SUCCESS,
      samlStatusMessage: null,
      assertion:         assertion,
    });

    // Optionally sign the response envelope
    if (signResponse) {
      const canonicalized = samlResponse
        .replace(/\r\n/g, '').replace(/\n/g, '')
        .replace(/>(\s*)</g, '><').trim();

      const sig = new SignedXml(null, {
        signatureAlgorithm: sigAlgUri[sigAlg] || sigAlgUri['rsa-sha256'],
      });
      sig.addReference(
        constants.ELEMENTS.RESPONSE.SIGNATURE_LOCATION_PATH,
        ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
        digestAlgUri[digestAlg] || digestAlgUri['sha256']
      );
      sig.signingKey = key;
      const pemCert = encoders.removeHeaders(cert);
      sig.keyInfoProvider = {
        getKeyInfo: function (k, prefix) {
          prefix = prefix ? prefix + ':' : '';
          return `<${prefix}X509Data><${prefix}X509Certificate>${pemCert}</${prefix}X509Certificate></${prefix}X509Data>`;
        }
      };
      sig.computeSignature(canonicalized, {
        location: { action: 'after', reference: "//*[local-name(.)='Issuer']" }
      });
      samlResponse = sig.getSignedXml();
    }

    const b64 = Buffer.from(samlResponse).toString('base64');
    res.json({ xml: samlResponse, base64: b64, acs_url: acsUrl, relay_state: relayState });
  } catch (e) {
    console.error('[saml-engine] sign-xml error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// verify-saml: check the XML-DSIG signature and time conditions of a base64 SAMLResponse.
app.post('/verify-saml', function (req, res) {
  const base64 = req.body.base64 || '';
  const checks  = [];
  let verdict   = 'ACCEPT';

  const pass   = (name, detail) => checks.push({ name, pass: true,  detail });
  const reject = (name, detail) => { checks.push({ name, pass: false, detail }); verdict = 'REJECT'; };

  // 1. Decode
  let xmlStr;
  try {
    xmlStr = Buffer.from(base64, 'base64').toString('utf8');
    pass('Base64', 'decoded successfully');
  } catch (e) {
    reject('Base64', 'cannot decode: ' + e.message);
    return res.json({ checks, verdict });
  }

  // 2. Parse XML
  let doc;
  try {
    doc = new DOMParser().parseFromString(xmlStr, 'application/xml');
    if (!doc || !doc.documentElement) throw new Error('empty document');
    pass('XML structure', doc.documentElement.localName);
  } catch (e) {
    reject('XML structure', e.message);
    return res.json({ checks, verdict });
  }

  // 3. Signature
  try {
    const SignedXml = require('xml-crypto').SignedXml;
    const encoders  = require('./lib/samlp-vendored/lib/encoders');
    const certStrip = encoders.removeHeaders(cert);

    const sigNodes = doc.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature');
    if (sigNodes.length === 0) {
      reject('Signature', 'no Signature element found');
    } else {
      // Verify all signatures (response-level + assertion-level)
      let allValid = true;
      const errors = [];
      for (let i = 0; i < sigNodes.length; i++) {
        const sig = new SignedXml();
        sig.keyInfoProvider = {
          getKeyInfo: () => '<X509Data></X509Data>',
          getKey:     () => `-----BEGIN CERTIFICATE-----\n${certStrip}\n-----END CERTIFICATE-----`,
        };
        sig.loadSignature(sigNodes[i]);
        const valid = sig.checkSignature(xmlStr);
        if (!valid) {
          allValid = false;
          errors.push(...(sig.validationErrors || ['unknown error']));
        }
      }
      if (allValid) {
        pass('Signature (XML-DSIG)', `${sigNodes.length} signature(s) valid`);
      } else {
        reject('Signature (XML-DSIG)', errors.join('; '));
      }
    }
  } catch (e) {
    reject('Signature', 'verification error: ' + e.message);
  }

  // 4. Time conditions (Conditions element on the Assertion)
  const samlNs = 'urn:oasis:names:tc:SAML:2.0:assertion';
  try {
    const now = Date.now();
    const condNodes = doc.getElementsByTagNameNS(samlNs, 'Conditions');
    if (condNodes.length === 0) {
      pass('Time conditions', 'no Conditions element (no time restriction)');
    } else {
      const cond = condNodes[0];
      const notBefore    = cond.getAttribute('NotBefore');
      const notOnOrAfter = cond.getAttribute('NotOnOrAfter');
      if (notBefore) {
        const nb = Date.parse(notBefore);
        if (now < nb) {
          reject('NotBefore', `not valid yet, valid from ${notBefore}`);
        } else {
          pass('NotBefore', notBefore);
        }
      }
      if (notOnOrAfter) {
        const nooa = Date.parse(notOnOrAfter);
        if (now >= nooa) {
          reject('NotOnOrAfter', `expired at ${notOnOrAfter}`);
        } else {
          const secs = Math.round((nooa - now) / 1000);
          pass('NotOnOrAfter', `valid, expires in ${secs}s`);
        }
      }
    }
  } catch (e) {
    reject('Time conditions', e.message);
  }

  // 5. NameID
  try {
    const nameIds = doc.getElementsByTagNameNS(samlNs, 'NameID');
    if (nameIds.length > 0) {
      pass('NameID', nameIds[0].textContent || '(empty)');
    } else {
      reject('NameID', 'NameID element not found');
    }
  } catch (e) {
    reject('NameID', e.message);
  }

  res.json({ checks, verdict });
});

app.post('/sign-direct', function (req, res) {
  const user       = req.body.user        || {};
  const samlConfig = req.body.saml_config || {};

  // Build full IdP options but override the intercept hook so signing is immediate.
  const cfg = buildIdpOptions(samlConfig);
  cfg.transformAssertion = function (doc, callback) {
    callback(null, doc);
  };

  samlp.getSamlResponse(cfg, user, function (err, samlResponse) {
    if (err) {
      console.error('[saml-engine] sign-direct error:', err.message);
      return res.status(500).json({ error: err.message });
    }
    const xmlStr  = samlResponse.toString();
    const b64     = Buffer.from(xmlStr).toString('base64');
    const acsUrl  = samlConfig.acs_url  || ACS_URL  || '';
    const relayState = samlConfig.relay_state || '';
    res.json({ xml: xmlStr, base64: b64, acs_url: acsUrl, relay_state: relayState });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Routes
// ─────────────────────────────────────────────────────────────────────────────

// Metadata
app.get('/metadata', function (req, res) {
  const customIssuer = req.query.issuer || ISSUER;
  const options = Object.assign({}, idpOptions, { issuer: customIssuer });
  // Shadow headers to force samlp.metadata to use the public tunnel URL
  try {
    const u = new URL(PUBLIC_BASE);
    req.headers['x-forwarded-host'] = u.host;
    req.headers['x-forwarded-proto'] = u.protocol.replace(':', '');
  } catch (e) {
    console.error('[saml-engine] Metadata header shadowing error:', e.message);
  }
  samlp.metadata(options)(req, res);
});

// SSO - parse SAML AuthnRequest, redirect to Go login if unauthenticated
app.get('/saml/sso', function (req, res) {
  // Force AuthN: skip the silent-SSO shortcut below even if a session already
  // exists, so the user is always sent back through /login/username. Defaults
  // to forced (force_authn !== false, not === true): masso is a testing tool,
  // so always exercising the real login phase is what testers want by default -
  // silently reusing a session is the opt-in, via an explicit force_authn: false.
  // samlJustAuthenticated exempts the one pass immediately after a fresh login
  // (the GET /signin replay re-enters this same handler) - without it, ForceAuthn
  // would bounce the user back to login forever, unable to ever complete SSO.
  const justAuthenticated = req.session && req.session.samlJustAuthenticated === true;
  if (req.session) delete req.session.samlJustAuthenticated;
  const samlConfig = (req.session && req.session.samlConfig) || {};
  const forceAuthn = samlConfig.force_authn !== false && !justAuthenticated;
  if (req.session && req.session.samlUser && !forceAuthn) {
    const dynamicOptions = buildIdpOptions(samlConfig);
    return samlp.auth(dynamicOptions)(req, res, function (err) {
      if (err) { console.error('[saml-engine] SSO error:', err); res.status(500).send(err.message); }
    });
  }
  // Store the full query for replay after login.
  // Use a relative URL so the browser stays on the same host (tunnel or localhost),
  // keeping the session cookie valid regardless of how the IdP was reached.
  req.session.samlQuery = req.originalUrl;
  res.redirect('/login/username?authRequestID=saml-sso');
});

app.post('/saml/sso', function (req, res) {
  const samlConfig = (req.session && req.session.samlConfig) || {};
  const forceAuthn = samlConfig.force_authn !== false;
  if (req.session && req.session.samlUser && !forceAuthn) {
    const dynamicOptions = buildIdpOptions(samlConfig);
    return samlp.auth(dynamicOptions)(req, res, function (err) {
      if (err) { console.error('[saml-engine] SSO error:', err); res.status(500).send(err.message); }
    });
  }
  req.session.samlBody = req.body;
  res.redirect('/login/username?authRequestID=saml-sso');
});

// Signin - called after Go login authenticates the user
app.get('/signin', function (req, res) {
  if (req.query.userJSON) {
    try {
      req.session.samlUser = JSON.parse(req.query.userJSON);
      if (req.query.samlConfigJSON) {
        req.session.samlConfig = JSON.parse(req.query.samlConfigJSON);
      }
      // The replay below re-enters /saml/sso's GET handler, which also gates on
      // force_authn - without this, ForceAuthn would bounce the user back to
      // /login/username forever, even immediately after they just authenticated,
      // since that handler can't otherwise tell "fresh login" apart from "silent
      // reuse of an old session". One-shot: consumed by the very next /saml/sso
      // pass, so a later genuinely-silent SSO attempt is still correctly forced.
      req.session.samlJustAuthenticated = true;
    } catch (e) {
      return res.status(400).send('Invalid JSON in request');
    }
  }

  // Replay the original SAML SSO request
  if (req.session.samlQuery) {
    const replay = req.session.samlQuery;
    delete req.session.samlQuery;
    return res.redirect(replay);
  }
  if (req.session.samlBody) {
    // Re-issue as internal POST
    req.body = req.session.samlBody;
    delete req.session.samlBody;

    const samlConfig = req.session.samlConfig || {};
    const dynamicOptions = buildIdpOptions(samlConfig);
    return samlp.auth(dynamicOptions)(req, res, function (err) {
      if (err) { console.error('[saml-engine] SSO error:', err); res.status(500).send(err.message); }
    });
  }

  res.send('Signed in. No pending SAML request - initiate SSO from the SP.');
});

app.post('/signin', function (req, res) {
  if (req.body.userJSON) {
    try {
      req.session.samlUser = JSON.parse(req.body.userJSON);
      if (req.body.samlConfigJSON) {
        req.session.samlConfig = JSON.parse(req.body.samlConfigJSON);
      }
    } catch (e) {
      return res.status(400).send('Invalid JSON in request');
    }
  }

  const samlConfig = req.session.samlConfig || {};
  const dynamicOptions = buildIdpOptions(samlConfig);
  return samlp.auth(dynamicOptions)(req, res, function (err) {
    if (err) { console.error('[saml-engine] SSO error:', err); res.status(500).send(err.message); }
  });
});

// SLO
app.get('/saml/slo', function (req, res) {
  req.session.destroy();
  res.send('Logged out from SAML IdP');
});

app.post('/saml/slo', function (req, res) {
  req.session.destroy();
  res.send('Logged out from SAML IdP');
});

// ─────────────────────────────────────────────────────────────────────────────
// Start
// ─────────────────────────────────────────────────────────────────────────────

app.listen(parseInt(PORT), '127.0.0.1', function () {
  console.log(`[saml-engine] SAML IdP listening on 127.0.0.1:${PORT}`);
  console.log(`[saml-engine] Issuer: ${ISSUER}`);
  console.log(`[saml-engine] ACS URL: ${ACS_URL || '(dynamic from AuthnRequest)'}`);
  console.log(`[saml-engine] Go intercept: ${GO_INTERCEPT_URL}`);
});
