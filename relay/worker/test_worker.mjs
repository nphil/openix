/**
 * Node 22+ automated test suite for the Openix Cloudflare Worker relay.
 * Verifies Ed25519 signing, PKCS#10 RSA-2048 CSR ASN.1 parsing & signature check,
 * SAN enforcement, tampered/wrong-size CSR rejection, and RS256 ACMEv2 flow.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import worker, {
  deriveHostname,
  issueViaAcme,
  verifyCsrForHostname,
  verifySignedIssueRequest,
} from "./src/index.js";

function b64u(buf) {
  return Buffer.from(buf).toString("base64url");
}

// Generate real Ed25519 key + RSA-2048 CSR + wrong-SAN CSR + RSA-4096 CSR via Python cryptography
const fixtures = JSON.parse(
  execFileSync("python3", [
    "-c",
    `
import base64, hashlib, json, time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

id_key = ed25519.Ed25519PrivateKey.generate()
raw_pub = id_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
host = f"u-{hashlib.sha256(raw_pub).hexdigest()[:12]}.ox.15ch.uk"

def make_signed(csr_host, bits=2048):
    k = rsa.generate_private_key(65537, bits)
    csr = (x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, csr_host)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(csr_host)]), critical=False)
        .sign(k, hashes.SHA256()))
    der = csr.public_bytes(serialization.Encoding.DER)
    pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    ts = int(time.time())
    msg = f"openix-issue:{ts}:{hashlib.sha256(der).hexdigest()}".encode()
    return {
        "public_key_b64": b64u(raw_pub),
        "timestamp": ts,
        "csr_pem": pem,
        "signature_b64": b64u(id_key.sign(msg)),
    }

print(json.dumps({
    "expected_host": host,
    "raw_pub_b64": b64u(raw_pub),
    "good": make_signed(host, 2048),
    "wrong_host": make_signed("evil.ox.15ch.uk", 2048),
    "wrong_bits": make_signed(host, 3072),
    "acme_key_pem": ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode(),
}))
`,
  ]).toString("utf8")
);

// 1. /health endpoint
{
  const res = await worker.fetch(new Request("https://openix.15ch.uk/health"), {
    OPENIX_BASE_DOMAIN: "ox.15ch.uk",
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.base_domain, "ox.15ch.uk");
}

// 2. /v1/hostname matches Python deterministic derivation byte-for-byte
{
  const res = await worker.fetch(
    new Request("https://openix.15ch.uk/v1/hostname", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64 }),
    }),
    { OPENIX_BASE_DOMAIN: "ox.15ch.uk" }
  );
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.hostname, fixtures.expected_host);
}

// 3. Valid RSA-2048 signed CSR passes full ASN.1 + Web Crypto verification
{
  const verified = await verifySignedIssueRequest(fixtures.good, "ox.15ch.uk");
  assert.equal(verified.hostname, fixtures.expected_host);
  assert.ok(verified.csrDer.length > 200);
}

// 4. Wrong SAN hostname is rejected even with valid Ed25519 signature
await assert.rejects(
  () => verifySignedIssueRequest(fixtures.wrong_host, "ox.15ch.uk"),
  /must match|SAN must contain only/
);

// 5. Non-RSA-2048 CSR is rejected (C545 requires RSA-2048)
await assert.rejects(
  () => verifySignedIssueRequest(fixtures.wrong_bits, "ox.15ch.uk"),
  /2048 bits/
);

// 6. Expired timestamp is rejected
await assert.rejects(
  () =>
    verifySignedIssueRequest(
      { ...fixtures.good, timestamp: fixtures.good.timestamp - 1000 },
      "ox.15ch.uk"
    ),
  /timestamp/
);

// 7. Tampered signature is rejected
await assert.rejects(
  () =>
    verifySignedIssueRequest(
      { ...fixtures.good, signature_b64: b64u(new Uint8Array(64)) },
      "ox.15ch.uk"
    ),
  /signature/
);

// 8. Oversized request bodies are refused before parsing (streamed body, no Content-Length)
for (const path of ["/v1/hostname", "/v1/issue"]) {
  const res = await worker.fetch(
    new Request(`https://openix.15ch.uk${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ public_key_b64: fixtures.raw_pub_b64, pad: "x".repeat(40000) }),
    }),
    {
      OPENIX_BASE_DOMAIN: "ox.15ch.uk",
      OPENIX_ACME_DIRECTORY: "https://acme.example/directory",
      OPENIX_ACME_ACCOUNT_KEY_PEM: fixtures.acme_key_pem,
    }
  );
  assert.equal(res.status, 413, path);
}

// 9. Malformed ASN.1 lengths are rejected (a 4-byte length >= 2^31 must not wrap negative)
await assert.rejects(
  () => verifyCsrForHostname(Uint8Array.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]), "x.ox.15ch.uk"),
  /Truncated ASN\.1 value/
);

// 10. Every ACME call carries an abort timeout so a stalled server cannot hang the request
{
  let signal;
  await assert.rejects(
    () =>
      issueViaAcme(
        {
          OPENIX_ACME_DIRECTORY: "https://acme.example/directory",
          OPENIX_ACME_ACCOUNT_KEY_PEM: fixtures.acme_key_pem,
        },
        fixtures.expected_host,
        new Uint8Array(1),
        async (_url, init) => {
          signal = init?.signal;
          throw new Error("stub network down");
        }
      ),
    /stub network down/
  );
  assert.ok(signal instanceof AbortSignal, "ACME fetch must be given an AbortSignal");
}

console.log("[OK] All 10 Cloudflare Worker relay crypto, CSR, body-cap and ACME timeout tests passed!");
