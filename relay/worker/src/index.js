/**
 * Openix Stateless Certificate Relay — Cloudflare Worker (zero dependencies).
 *
 * Runs 100% isolated on Cloudflare's edge (zero servers, zero VPS, zero Tailscale).
 *
 * Security model:
 * - Each Home Assistant installation generates its own Ed25519 identity keypair
 *   and RSA-2048 TLS broker private key locally. Private keys NEVER touch this Worker.
 * - Subdomains are deterministically bound to the caller's Ed25519 public key:
 *     u-<sha256(raw_ed25519_pubkey)[:12]>.<OPENIX_BASE_DOMAIN>
 * - Every /v1/issue call verifies:
 *     1. Timestamp freshness (±300 s)
 *     2. Ed25519 signature over `openix-issue:{ts}:{sha256(csr_der)}`
 *     3. PKCS#10 CSR self-signature (RSA SHA-256), key size == RSA-2048,
 *        SAN contains ONLY DNS:<expected_host> (no wildcards, no IPs),
 *        and optional CN matches <expected_host>.
 * - Submits the CSR to AWS ACM Public ACME (RFC 8555) using the Worker's encrypted
 *   ACME account key secret (supports PKCS#8 RSA RS256 or EC P-256 ES256, plus EAB),
 *   verifies the returned leaf chains to Amazon Root CA 1, and returns fullchain_pem.
 */

const MAX_CLOCK_SKEW_S = 300;
const MAX_CSR_BYTES = 16384;
const MAX_BODY_BYTES = 32768; // same cap as the Python relay's client_max_size
const ACME_FETCH_TIMEOUT_MS = 20000;
const AMAZON_ROOT_CA_1_SHA256 =
  "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e";
const AMAZON_ROOT_CA_1_CROSS_SIGNED_SHA256 =
  "87dcd4dc74640a322cd205552506d1be64f12596258096544986b4850bc72706";

// In-isolate sliding window fallback (pair with Cloudflare Rate Limiting Rules in dashboard)
const ipBuckets = new Map();
const installBuckets = new Map();

// ---------------------------------------------------------------------------
// Encoding & Crypto Helpers
// ---------------------------------------------------------------------------

function b64uEncode(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(str) {
  const s = String(str).trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem, label) {
  const re = new RegExp(
    `-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`
  );
  const m = String(pem).match(re);
  if (!m) throw new Error(`Missing PEM block for ${label}`);
  const b64 = m[1].replace(/\s+/g, "");
  return b64uDecode(b64);
}

function splitPemCerts(fullchainPem) {
  const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const ders = [];
  let m;
  while ((m = re.exec(fullchainPem)) !== null) {
    ders.push(b64uDecode(m[1].replace(/\s+/g, "")));
  }
  return ders;
}

async function sha256Hex(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function deriveHostname(rawPubKey, baseDomain) {
  if (rawPubKey.length !== 32) {
    throw new Error("Ed25519 public key must be 32 raw bytes");
  }
  const digest = await sha256Hex(rawPubKey);
  const domain = String(baseDomain || "ox.15ch.uk").replace(/^\.+|\.+$/g, "").toLowerCase();
  return {
    installId: digest.slice(0, 12),
    hostname: `u-${digest.slice(0, 12)}.${domain}`,
  };
}

// ---------------------------------------------------------------------------
// Minimal Strict ASN.1 DER Parser (for PKCS#10 CSR & X.509 Verification)
// ---------------------------------------------------------------------------

function readAsn1(bytes, offset = 0) {
  if (offset >= bytes.length) throw new Error("Unexpected end of ASN.1");
  const tag = bytes[offset];
  let pos = offset + 1;
  if (pos >= bytes.length) throw new Error("Truncated ASN.1 length");
  let len = bytes[pos++];
  if (len & 0x80) {
    const numBytes = len & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > bytes.length) {
      throw new Error("Invalid ASN.1 length encoding");
    }
    len = 0;
    // Multiply instead of shifting: `<< 8` wraps to a negative number once a 4-byte length
    // reaches 2^31, which would slip past the truncation check below.
    for (let i = 0; i < numBytes; i++) len = len * 256 + bytes[pos++];
  }
  if (pos + len > bytes.length) throw new Error("Truncated ASN.1 value");
  const start = offset;
  const headerLen = pos - offset;
  const value = bytes.subarray(pos, pos + len);
  const end = pos + len;
  return { tag, start, headerLen, value, end, raw: bytes.subarray(start, end) };
}

function readChildren(value) {
  const out = [];
  let off = 0;
  while (off < value.length) {
    const node = readAsn1(value, off);
    out.push(node);
    off = node.end;
  }
  return out;
}

function decodeOid(bytes) {
  if (bytes.length === 0) return "";
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let acc = 0;
  for (let i = 1; i < bytes.length; i++) {
    acc = (acc << 7) | (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      parts.push(acc);
      acc = 0;
    }
  }
  return parts.join(".");
}

function decodeStr(bytes) {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

/**
 * Parse and cryptographically verify a PKCS#10 CSR for Openix C545 compatibility:
 * - Valid RSA-SHA256 self-signature
 * - RSA-2048 public key
 * - SAN contains ONLY DNS:<expectedHost> (no IPs, no wildcards, no extra names)
 * - Optional Common Name matches <expectedHost>
 */
export async function verifyCsrForHostname(csrDer, expectedHost) {
  const root = readAsn1(csrDer, 0);
  if (root.tag !== 0x30 || root.end !== csrDer.length) {
    throw new Error("CSR is not a valid ASN.1 SEQUENCE");
  }
  const [criNode, sigAlgNode, sigBitsNode] = readChildren(root.value);
  if (!criNode || !sigAlgNode || !sigBitsNode || criNode.tag !== 0x30 || sigBitsNode.tag !== 0x03) {
    throw new Error("Malformed PKCS#10 CSR structure");
  }

  // Check signature algorithm OID (sha256WithRSAEncryption = 1.2.840.113549.1.1.11)
  const sigAlgParts = readChildren(sigAlgNode.value);
  const sigOid = sigAlgParts[0]?.tag === 0x06 ? decodeOid(sigAlgParts[0].value) : "";
  const hashName =
    sigOid === "1.2.840.113549.1.1.11"
      ? "SHA-256"
      : sigOid === "1.2.840.113549.1.1.12"
      ? "SHA-384"
      : sigOid === "1.2.840.113549.1.1.13"
      ? "SHA-512"
      : null;
  if (!hashName) {
    throw new Error(`Unsupported CSR signature algorithm OID: ${sigOid}`);
  }

  // CertificationRequestInfo: version, subject, subjectPKInfo, attributes [0]
  const criParts = readChildren(criNode.value);
  if (criParts.length < 3) throw new Error("Incomplete CertificationRequestInfo");
  const subjectNode = criParts[1];
  const spkiNode = criParts[2];
  const attrsNode = criParts[3];

  // Verify public key is RSA-2048 and verify CSR self-signature via Web Crypto
  const spkiParts = readChildren(spkiNode.value);
  const pkAlgParts = readChildren(spkiParts[0].value);
  const pkOid = pkAlgParts[0]?.tag === 0x06 ? decodeOid(pkAlgParts[0].value) : "";
  if (pkOid !== "1.2.840.113549.1.1.1") {
    throw new Error("CSR must use an RSA-2048 key (required by Winix C545)");
  }
  const pubKey = await crypto.subtle.importKey(
    "spki",
    spkiNode.raw,
    { name: "RSASSA-PKCS1-v1_5", hash: hashName },
    true,
    ["verify"]
  );
  if (pubKey.algorithm.modulusLength !== 2048) {
    throw new Error(
      `CSR RSA key must be 2048 bits (got ${pubKey.algorithm.modulusLength})`
    );
  }
  if (sigBitsNode.value[0] !== 0x00) {
    throw new Error("Invalid CSR signature BIT STRING padding");
  }
  const sigBytes = sigBitsNode.value.subarray(1);
  const sigOk = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    pubKey,
    sigBytes,
    criNode.raw
  );
  if (!sigOk) throw new Error("CSR self-signature is invalid");

  // Validate optional Common Name (2.5.4.3)
  for (const rdn of readChildren(subjectNode.value)) {
    for (const atv of readChildren(rdn.value)) {
      const [oidNode, valNode] = readChildren(atv.value);
      if (oidNode?.tag === 0x06 && decodeOid(oidNode.value) === "2.5.4.3" && valNode) {
        const cn = decodeStr(valNode.value).toLowerCase();
        if (cn !== expectedHost) {
          throw new Error(`CSR Common Name must match ${expectedHost} (got ${cn})`);
        }
      }
    }
  }

  // Extract SAN extension (2.5.29.17) inside extensionRequest (1.2.840.113549.1.9.14)
  let foundSan = false;
  const dnsNames = [];
  let hasNonDnsSan = false;

  if (attrsNode && attrsNode.tag === 0xa0) {
    for (const attr of readChildren(attrsNode.value)) {
      const [attrOidNode, attrValsNode] = readChildren(attr.value);
      if (!attrOidNode || attrOidNode.tag !== 0x06) continue;
      if (decodeOid(attrOidNode.value) !== "1.2.840.113549.1.9.14") continue;
      for (const extSeq of readChildren(attrValsNode.value)) {
        for (const ext of readChildren(extSeq.value)) {
          const extParts = readChildren(ext.value);
          if (!extParts[0] || extParts[0].tag !== 0x06) continue;
          if (decodeOid(extParts[0].value) !== "2.5.29.17") continue;
          const oct = extParts[extParts.length - 1];
          if (!oct || oct.tag !== 0x04) continue;
          foundSan = true;
          const sanSeq = readAsn1(oct.value, 0);
          for (const nameNode of readChildren(sanSeq.value)) {
            if (nameNode.tag === 0x82) {
              dnsNames.push(decodeStr(nameNode.value).toLowerCase());
            } else {
              hasNonDnsSan = true;
            }
          }
        }
      }
    }
  }

  if (!foundSan) throw new Error("CSR must include a SubjectAlternativeName extension");
  if (hasNonDnsSan || dnsNames.length !== 1 || dnsNames[0] !== expectedHost) {
    throw new Error(
      `CSR SAN must contain only DNS:${expectedHost} (got ${JSON.stringify(dnsNames)})`
    );
  }
}

export async function verifySignedIssueRequest(body, baseDomain, nowSec = Date.now() / 1000) {
  const pubB64 = String(body.public_key_b64 || "");
  const timestamp = Number(body.timestamp);
  const csrPem = String(body.csr_pem || "");
  const sigB64 = String(body.signature_b64 || "");

  if (!Number.isFinite(timestamp) || Math.abs(nowSec - timestamp) > MAX_CLOCK_SKEW_S) {
    throw new Error("Request timestamp outside allowed ±5 minute window");
  }
  if (csrPem.length > MAX_CSR_BYTES) {
    throw new Error("CSR exceeds maximum allowed size");
  }

  let rawPub;
  let edPubKey;
  try {
    rawPub = b64uDecode(pubB64);
    if (rawPub.length !== 32) throw new Error("Invalid key length");
    edPubKey = await crypto.subtle.importKey("raw", rawPub, { name: "Ed25519" }, false, [
      "verify",
    ]);
  } catch {
    throw new Error("Invalid Ed25519 public_key_b64");
  }

  let csrDer;
  try {
    csrDer = pemToDer(csrPem, "CERTIFICATE REQUEST");
  } catch {
    throw new Error("Invalid PEM CSR");
  }

  const csrHash = await sha256Hex(csrDer);
  const msg = new TextEncoder().encode(`openix-issue:${Math.trunc(timestamp)}:${csrHash}`);
  let sigOk = false;
  try {
    sigOk = await crypto.subtle.verify("Ed25519", edPubKey, b64uDecode(sigB64), msg);
  } catch {
    sigOk = false;
  }
  if (!sigOk) throw new Error("Invalid Ed25519 request signature");

  const { installId, hostname } = await deriveHostname(rawPub, baseDomain);
  await verifyCsrForHostname(csrDer, hostname);
  return { installId, hostname, csrDer };
}

// ---------------------------------------------------------------------------
// Pure Web Crypto RFC 8555 ACMEv2 Client (RS256 & ES256 + EAB)
// ---------------------------------------------------------------------------

async function importAccountKey(pem) {
  const der = pemToDer(pem, "PRIVATE KEY");
  // Try RSA PKCS#8 first (matches existing AWS ACME account.key), then EC P-256 PKCS#8
  try {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      der,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      true,
      ["sign"]
    );
    const jwkFull = await crypto.subtle.exportKey("jwk", key);
    return {
      key,
      alg: "RS256",
      signParams: { name: "RSASSA-PKCS1-v1_5" },
      jwk: { e: jwkFull.e, kty: "RSA", n: jwkFull.n },
    };
  } catch {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      der,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"]
    );
    const jwkFull = await crypto.subtle.exportKey("jwk", key);
    return {
      key,
      alg: "ES256",
      signParams: { name: "ECDSA", hash: "SHA-256" },
      jwk: { crv: "P-256", kty: "EC", x: jwkFull.x, y: jwkFull.y },
    };
  }
}

async function signJws(acct, protectedObj, payloadObj) {
  const enc = new TextEncoder();
  const protB64 = b64uEncode(enc.encode(JSON.stringify(protectedObj)));
  const payB64 =
    payloadObj === "" ? "" : b64uEncode(enc.encode(JSON.stringify(payloadObj)));
  const signingInput = enc.encode(`${protB64}.${payB64}`);
  const sigBuf = await crypto.subtle.sign(acct.signParams, acct.key, signingInput);
  return { protected: protB64, payload: payB64, signature: b64uEncode(new Uint8Array(sigBuf)) };
}

async function buildEab(jwk, newAccountUrl, kid, hmacB64u) {
  const enc = new TextEncoder();
  const protB64 = b64uEncode(
    enc.encode(JSON.stringify({ alg: "HS256", kid, url: newAccountUrl }))
  );
  const payB64 = b64uEncode(enc.encode(JSON.stringify(jwk)));
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    b64uDecode(hmacB64u),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", hmacKey, enc.encode(`${protB64}.${payB64}`));
  return { protected: protB64, payload: payB64, signature: b64uEncode(new Uint8Array(sigBuf)) };
}

async function verifyAmazonRootChain(fullchainPem) {
  const ders = splitPemCerts(fullchainPem);
  if (ders.length === 0) throw new Error("ACME returned empty certificate chain");
  for (const der of ders) {
    const fp = await sha256Hex(der);
    if (fp === AMAZON_ROOT_CA_1_SHA256 || fp === AMAZON_ROOT_CA_1_CROSS_SIGNED_SHA256) {
      return true;
    }
  }
  // Check if any non-self-signed cert in the chain is issued directly by Amazon Root CA 1 (O=Amazon)
  for (const der of ders) {
    const cert = readAsn1(der, 0);
    const tbs = readChildren(cert.value)[0];
    const tbsChildren = readChildren(tbs.value);
    const hasExplicitVersion = tbsChildren[0]?.tag === 0xa0;
    const issuerNode = tbsChildren[hasExplicitVersion ? 3 : 2];
    const subjectNode = tbsChildren[hasExplicitVersion ? 5 : 4];
    if (issuerNode && subjectNode && b64uEncode(issuerNode.raw) !== b64uEncode(subjectNode.raw)) {
      let cn = "";
      let org = "";
      for (const rdn of readChildren(issuerNode.value)) {
        for (const atv of readChildren(rdn.value)) {
          const [oidNode, valNode] = readChildren(atv.value);
          if (!oidNode || oidNode.tag !== 0x06 || !valNode) continue;
          const oid = decodeOid(oidNode.value);
          if (oid === "2.5.4.3") cn = decodeStr(valNode.value);
          if (oid === "2.5.4.10") org = decodeStr(valNode.value);
        }
      }
      if (cn === "Amazon Root CA 1" && org === "Amazon") return true;
    }
  }
  throw new Error("Issued certificate does not chain to Amazon Root CA 1");
}

function extractLeafValidity(fullchainPem) {
  try {
    const ders = splitPemCerts(fullchainPem);
    const cert = readAsn1(ders[0], 0);
    const tbs = readChildren(cert.value)[0];
    const parts = readChildren(tbs.value);
    const hasVer = parts[0]?.tag === 0xa0;
    const validity = parts[hasVer ? 4 : 3];
    const [nb, na] = readChildren(validity.value);
    const parseTime = (node) => {
      const s = decodeStr(node.value);
      if (node.tag === 0x17) {
        const yy = Number(s.slice(0, 2));
        const year = yy >= 50 ? 1900 + yy : 2000 + yy;
        return new Date(
          `${year}-${s.slice(2, 4)}-${s.slice(4, 6)}T${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)}Z`
        ).toISOString();
      }
      return new Date(
        `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`
      ).toISOString();
    };
    return { not_before: parseTime(nb), not_after: parseTime(na) };
  } catch {
    return { not_before: null, not_after: null };
  }
}

export async function issueViaAcme(env, hostname, csrDer, rawFetch = fetch) {
  // A stalled ACME server must fail this request promptly with a clear error instead of
  // hanging until the platform kills the Worker (the caller's daily quota is already spent).
  const fetchImpl = (url, init = {}) =>
    rawFetch(url, { ...init, signal: AbortSignal.timeout(ACME_FETCH_TIMEOUT_MS) });
  const dirUrl = String(env.OPENIX_ACME_DIRECTORY || "").trim();
  const keyPem = String(env.OPENIX_ACME_ACCOUNT_KEY_PEM || "").trim();
  if (!dirUrl || !keyPem) {
    throw new Error("Worker ACME secrets not configured");
  }
  const acct = await importAccountKey(keyPem);

  const dirResp = await fetchImpl(dirUrl);
  if (!dirResp.ok) throw new Error(`ACME directory failed (${dirResp.status})`);
  const directory = await dirResp.json();

  let nonce = null;
  async function getNonce() {
    if (nonce) {
      const n = nonce;
      nonce = null;
      return n;
    }
    const r = await fetchImpl(directory.newNonce, { method: "HEAD" });
    const h = r.headers.get("Replay-Nonce");
    if (!h) throw new Error("ACME server did not provide Replay-Nonce");
    return h;
  }

  let accountUrl = String(env.OPENIX_ACME_ACCOUNT_URL || "").trim() || null;

  async function acmePost(url, payload, useJwk = false) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const n = await getNonce();
      const prot = { alg: acct.alg, nonce: n, url };
      if (useJwk) prot.jwk = acct.jwk;
      else prot.kid = accountUrl;

      const body = JSON.stringify(await signJws(acct, prot, payload));
      const resp = await fetchImpl(url, {
        method: "POST",
        headers: { "Content-Type": "application/jose+json" },
        body,
      });
      const nextNonce = resp.headers.get("Replay-Nonce");
      if (nextNonce) nonce = nextNonce;
      const text = await resp.text();
      if (resp.status === 400 && text.includes("badNonce") && attempt < 2) continue;
      return { status: resp.status, headers: resp.headers, text };
    }
    throw new Error("ACME request failed after badNonce retries");
  }

  // Locate existing AWS ACME account (or register once if EAB secrets are supplied)
  if (!accountUrl) {
    const lookup = await acmePost(directory.newAccount, { onlyReturnExisting: true }, true);
    if (lookup.status === 200 || lookup.status === 201) {
      accountUrl = lookup.headers.get("Location");
    } else if (env.OPENIX_ACME_EAB_KID && env.OPENIX_ACME_EAB_HMAC) {
      const eab = await buildEab(
        acct.jwk,
        directory.newAccount,
        env.OPENIX_ACME_EAB_KID,
        env.OPENIX_ACME_EAB_HMAC
      );
      const reg = await acmePost(
        directory.newAccount,
        { termsOfServiceAgreed: true, externalAccountBinding: eab },
        true
      );
      if (reg.status !== 200 && reg.status !== 201) {
        throw new Error(`ACME registration failed (${reg.status}): ${reg.text.slice(0, 240)}`);
      }
      accountUrl = reg.headers.get("Location");
    } else {
      throw new Error(
        `ACME account lookup failed (${lookup.status}): ${lookup.text.slice(0, 240)}`
      );
    }
    if (!accountUrl) throw new Error("ACME newAccount response missing Location header");
  }

  // Create order
  const ordResp = await acmePost(directory.newOrder, {
    identifiers: [{ type: "dns", value: hostname }],
  });
  if (ordResp.status !== 200 && ordResp.status !== 201) {
    throw new Error(`ACME newOrder failed (${ordResp.status}): ${ordResp.text.slice(0, 240)}`);
  }
  const orderUrl = ordResp.headers.get("Location");
  let order = JSON.parse(ordResp.text);

  if (order.status === "pending") {
    throw new Error(
      `AWS ACM pre-validation for ${hostname} is pending — verify the parent domain CNAME is active.`
    );
  }
  if (order.status === "ready") {
    const fin = await acmePost(order.finalize, { csr: b64uEncode(csrDer) });
    if (fin.status !== 200 && fin.status !== 201) {
      throw new Error(`ACME finalize failed (${fin.status}): ${fin.text.slice(0, 240)}`);
    }
    order = JSON.parse(fin.text);
  }

  const deadline = Date.now() + 25000;
  while (order.status === "pending" || order.status === "processing" || order.status === "ready") {
    if (Date.now() > deadline) throw new Error("Timed out waiting for AWS ACM to sign certificate");
    await new Promise((r) => setTimeout(r, 1500));
    const poll = await acmePost(orderUrl, "");
    if (poll.status !== 200) throw new Error(`ACME poll failed (${poll.status})`);
    order = JSON.parse(poll.text);
  }

  if (order.status !== "valid" || !order.certificate) {
    throw new Error(`ACME order did not succeed (status=${order.status})`);
  }

  const certResp = await acmePost(order.certificate, "");
  if (certResp.status !== 200) {
    throw new Error(`ACME certificate download failed (${certResp.status})`);
  }
  const fullchainPem = certResp.text.trim() + "\n";
  await verifyAmazonRootChain(fullchainPem);
  const { not_before, not_after } = extractLeafValidity(fullchainPem);

  return {
    hostname,
    fullchain_pem: fullchainPem,
    not_before,
    not_after,
  };
}

// ---------------------------------------------------------------------------
// Sliding-window Rate Limiter & HTTP Router
// ---------------------------------------------------------------------------

function allowBucket(map, key, maxEvents, windowMs) {
  const now = Date.now();
  const cutoff = now - windowMs;
  if (map.size > 4000) {
    for (const [k, arr] of map) {
      if (!arr.length || arr[arr.length - 1] < cutoff) map.delete(k);
    }
  }
  const arr = (map.get(key) || []).filter((t) => t >= cutoff);
  if (arr.length >= maxEvents) {
    map.set(key, arr);
    return false;
  }
  arr.push(now);
  map.set(key, arr);
  return true;
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

class PayloadTooLarge extends Error {}

/** Read and parse a JSON request body without ever buffering more than MAX_BODY_BYTES. */
async function readJsonBody(request) {
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > MAX_BODY_BYTES) throw new PayloadTooLarge("Request body too large");
  const chunks = [];
  let total = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        throw new PayloadTooLarge("Request body too large");
      }
      chunks.push(value);
    }
  }
  const all = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    all.set(chunk, offset);
    offset += chunk.length;
  }
  return JSON.parse(new TextDecoder().decode(all));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const baseDomain = String(env.OPENIX_BASE_DOMAIN || "ox.15ch.uk")
      .replace(/^\.+|\.+$/g, "")
      .toLowerCase();

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResp({
        ok: true,
        service: "openix-cert-relay-worker",
        base_domain: baseDomain,
        acme_configured: Boolean(env.OPENIX_ACME_DIRECTORY && env.OPENIX_ACME_ACCOUNT_KEY_PEM),
      });
    }

    // Optional private access key gate (off by default for public relay)
    if (env.OPENIX_ACCESS_KEY) {
      const provided = request.headers.get("X-Openix-Key") || "";
      if (provided !== env.OPENIX_ACCESS_KEY) {
        return jsonResp({ error: "Unauthorized" }, 401);
      }
    }

    if (request.method === "POST" && url.pathname === "/v1/hostname") {
      let body;
      try {
        body = await readJsonBody(request);
        const rawPub = b64uDecode(body.public_key_b64);
        const { hostname } = await deriveHostname(rawPub, baseDomain);
        return jsonResp({ hostname, base_domain: baseDomain });
      } catch (err) {
        if (err instanceof PayloadTooLarge) return jsonResp({ error: err.message }, 413);
        return jsonResp({ error: `Invalid request: ${err.message}` }, 400);
      }
    }

    if (request.method === "POST" && url.pathname === "/v1/issue") {
      if (!env.OPENIX_ACME_DIRECTORY || !env.OPENIX_ACME_ACCOUNT_KEY_PEM) {
        return jsonResp({ error: "Relay ACME backend not configured" }, 503);
      }

      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      const ipMax = Number(env.OPENIX_RATE_PER_IP_DAY || 25);
      const installMax = Number(env.OPENIX_RATE_PER_INSTALL_DAY || 5);
      if (!allowBucket(ipBuckets, ip, ipMax, 86400_000)) {
        return jsonResp({ error: "Rate limit exceeded for IP" }, 429);
      }

      let verified;
      try {
        const body = await readJsonBody(request);
        verified = await verifySignedIssueRequest(body, baseDomain);
      } catch (err) {
        return jsonResp({ error: err.message }, err instanceof PayloadTooLarge ? 413 : 400);
      }

      if (!allowBucket(installBuckets, verified.installId, installMax, 86400_000)) {
        return jsonResp({ error: "Daily issuance limit reached for this installation" }, 429);
      }

      try {
        const issued = await issueViaAcme(env, verified.hostname, verified.csrDer);
        return jsonResp(issued, 200);
      } catch (err) {
        return jsonResp({ error: err.message }, 502);
      }
    }

    return jsonResp({ error: "Not found" }, 404);
  },
};
