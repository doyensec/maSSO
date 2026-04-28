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

const cert = fs.readFileSync(path.join(__dirname, 'idp-public-cert.pem'));
const key = fs.readFileSync(path.join(__dirname, 'idp-private-key.pem'));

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
    transformAssertion: interceptBeforeSign,
    postEndpointPath:       '/saml/sso',
    redirectEndpointPath:   '/saml/sso',
    logoutEndpointPaths:    { redirect: '/saml/slo', post: '/saml/slo' },
    sessionIndex: cfg.session_index || '_' + require('crypto').randomBytes(16).toString('hex'),

    getPostURL: function (aud, samlRequestDom, req, callback) {
      const url = acsUrl || (req.body && req.body._acsUrl) || aud || '';
      callback(null, url);
    },

    getLogoutURL: function (req, callback) {
      callback(null, PUBLIC_BASE + '/saml/slo');
    },

    getUserFromRequest: function (req) {
      return req.session && req.session.samlUser;
    },

    responseHandler: function (response, opts, req, res, next) {
      return baseResponseHandler(response, opts, req, res, next, acsUrl);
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
    return baseResponseHandler(response, opts, req, res, next, ACS_URL);
  },

  profileMapper: MaliciousProfileMapper,
};

function baseResponseHandler(response, opts, req, res, next, configuredAcsUrl) {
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
  if (req.session) {
    req.session.destroy();
  }
}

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
  if (req.session && req.session.samlUser) {
    const samlConfig = req.session.samlConfig || {};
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
  if (req.session && req.session.samlUser) {
    const samlConfig = req.session.samlConfig || {};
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
