"""Unit tests for Openix certificates, Local Device CA, and stateless relay security."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import sys
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))
sys.path.insert(0, str(ROOT / "relay"))

from openix.acme import CertProvisionError, b64u, build_rsa_csr, validate_c545_chain  # noqa: E402
from openix.certs import _generate_local_device_ca, mint_purifier_credentials  # noqa: E402
from server import SlidingWindowLimiter, derive_hostname, verify_signed_csr  # noqa: E402


def _make_self_signed_cert(hostname: str, *, key_type: str = "rsa2048", key_encipherment: bool = True) -> tuple[str, str]:
    if key_type == "ecdsa":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=45))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=key_encipherment,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return cert_pem, key_pem


def test_local_device_ca_and_pkcs1_purifier_creds() -> None:
    ca_cert_pem, ca_key_pem = _generate_local_device_ca()
    dev_cert_pem, dev_key_pem = mint_purifier_credentials(ca_cert_pem, ca_key_pem, "aa:bb:cc:11:22:33")

    # Stock WFM60-SFP201 strictly requires PKCS#1 header & compact JSON payload
    assert dev_key_pem.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert dev_cert_pem.startswith("-----BEGIN CERTIFICATE-----")

    payload = json.dumps(
        {
            "headers": {"resultCode": "S100", "resultMessage": "device Info generated"},
            "body": {"privateKey": dev_key_pem, "deviceCert": dev_cert_pem},
            "statusCode": 200,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    assert len(payload) < 3600

    cert = x509.load_pem_x509_certificate(dev_cert_pem.encode("ascii"))
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    assert cns[0].value == "openix-aabbcc112233"


def test_validate_c545_chain_rejects_incompatible_certs() -> None:
    # Non-Amazon self-signed RSA2048 rejected
    cert_pem, key_pem = _make_self_signed_cert("test.example.com")
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(cert_pem, "test.example.com", private_key_pem=key_pem)
    assert exc.value.error_code == "cert_not_amazon_root"

    # ECDSA cert rejected
    ec_cert, ec_key = _make_self_signed_cert("test.example.com", key_type="ecdsa")
    with pytest.raises(CertProvisionError) as exc2:
        validate_c545_chain(ec_cert, "test.example.com", private_key_pem=ec_key)
    assert exc2.value.error_code == "cert_not_rsa2048"

    # Missing Key Encipherment rejected
    no_ke_cert, no_ke_key = _make_self_signed_cert("test.example.com", key_encipherment=False)
    with pytest.raises(CertProvisionError) as exc3:
        validate_c545_chain(no_ke_cert, "test.example.com", private_key_pem=no_ke_key)
    assert exc3.value.error_code == "cert_no_key_encipherment"


def test_relay_stateless_hostname_and_signed_csr_verification() -> None:
    id_key = ed25519.Ed25519PrivateKey.generate()
    raw_pub = id_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pub_b64 = b64u(raw_pub)
    expected_host = derive_hostname(raw_pub, "ox.15ch.uk")
    assert expected_host.startswith("u-") and expected_host.endswith(".ox.15ch.uk")

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = build_rsa_csr(srv_key, expected_host)
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    csr_der = csr.public_bytes(serialization.Encoding.DER)

    ts = int(time.time())
    msg = f"openix-issue:{ts}:{hashlib.sha256(csr_der).hexdigest()}".encode("ascii")
    sig_b64 = b64u(id_key.sign(msg))

    host, der_out, install_id = verify_signed_csr(pub_b64, ts, csr_pem, sig_b64, "ox.15ch.uk")
    assert host == expected_host
    assert der_out == csr_der
    assert len(install_id) == 12

    # Wrong hostname CSR must be rejected even if validly signed by same key
    wrong_csr = build_rsa_csr(srv_key, "evil.ox.15ch.uk")
    wrong_der = wrong_csr.public_bytes(serialization.Encoding.DER)
    wrong_msg = f"openix-issue:{ts}:{hashlib.sha256(wrong_der).hexdigest()}".encode("ascii")
    with pytest.raises(ValueError, match="CSR SAN must contain only"):
        verify_signed_csr(
            pub_b64,
            ts,
            wrong_csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            b64u(id_key.sign(wrong_msg)),
            "ox.15ch.uk",
        )

    # Expired timestamp must be rejected
    with pytest.raises(ValueError, match="timestamp"):
        verify_signed_csr(pub_b64, ts - 1000, csr_pem, sig_b64, "ox.15ch.uk")


def test_relay_rate_limiter() -> None:
    lim = SlidingWindowLimiter(max_events=2, window_s=10.0)
    assert lim.allow("k1", now=100.0) is True
    assert lim.allow("k1", now=101.0) is True
    assert lim.allow("k1", now=102.0) is False
    assert lim.allow("k1", now=111.0) is True
