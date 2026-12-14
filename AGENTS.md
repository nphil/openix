# Openix — Agent & Contributor Guide

## What This Project Is

**Openix** is a self-contained Home Assistant (HACS) integration and stateless certificate relay for 100% local, closed-case control of **Winix C545** air purifiers (I&C Technology `WFM60-SFP201`) over TLS 1.2 + strict local mTLS — without opening the case, flashing firmware, using the Winix Smart app, or creating a Winix account.

## Repository Layout

| Path | Contents |
| :--- | :--- |
| `hacs.json` | HACS integration manifest (`homeassistant >= 2025.2.0`) |
| `custom_components/openix/` | Self-contained HA integration (`requirements: []`): hub & state persistence (`hub.py`), MQTT 3.1.1 & C545 codec (`protocol.py`), in-process TLS 1.2 mTLS MQTT broker with OS TCP keepalive & power-outage cold-boot detection (`mqtt_server.py`), on-demand local HTTPS `/auth` (`auth_server.py`), certificate & Local Device CA manager (`certs.py`, `acme.py`), guided `/openix/pair`, `/openix/pair.py` & `/openix/pair.ps1` wizard (`provisioning.py`, `config_flow.py`), entities (`fan.py`, `switch.py`, `sensor.py`, `binary_sensor.py`), services (`services.yaml`), brand assets (`brand/`), and animated Lovelace card (`www/openix-card.js`) |
| `relay/` | Stateless certificate relay for zero-AWS onboarding (`u-<sha256(pubkey)[:12]>.<base_domain>`, private keys never leave HA): zero-dependency Cloudflare Worker (`relay/worker/`) and Docker option (`relay/server.py`) |
| `tests/` | Automated unit & loopback TLS 1.2 + mTLS end-to-end tests (`pytest`) |
| `README.md` | Public overview, HACS install, 3 cert modes, pairing guide, and card docs |
| `docs/protocol.md` | Verified GEN2 SoftAP (`DP0100`–`DP0400`), local `/auth`, TLS 1.2, and MQTT (`A100`–`A240`/`A211`) wire reference |
| `docs/public-integration-and-firmware.md` | Public onboarding architecture, AWS ACM Public ACME notes, and custom firmware feasibility |
| `docs/operations.md` | Operational notes, certificate renewal, troubleshooting, and recovery |
| `docs/research.md` | Hardware recon, live verification experiments, and prior art |
| `tools/` | Standalone CLI helpers (`softap_provision.py`, `check_broker_tls.py`, `enroll_broker.py`, `lan/`) |

## Verification Commands

```bash
uv run --with pytest --with aiohttp --with cryptography pytest -v tests/
node relay/worker/test_worker.mjs
python3 tools/softap_provision.py --self-test
node --check custom_components/openix/www/openix-card.js
node --check tools/lan/broker.mjs
```

## Rules & Hygiene

- **Never commit** proprietary APKs, extracted binaries, private keys/certs (`*.pem`, `*.key`), EAB secrets, user tokens, or private home MAC/IP/host details.
- Keep `README.md`, `AGENTS.md`, `docs/operations.md`, `docs/protocol.md`, `docs/research.md`, and `docs/public-integration-and-firmware.md` updated in the same change whenever verified behavior changes.
- Preserve strict mTLS (`CERT_REQUIRED` against `Openix Local Device CA`), OS TCP keepalive, and `ssl_handshake_timeout >= 45 s` (`WFM60-SFP201` takes ~14.5 s for RSA-2048 client signing; 45 s handles concurrent multi-unit reconnects).
- Preserve persisted device state (`openix.device_states`) so `A100`-only reconnects after HA restarts stay online immediately, and preserve offline-first broker startup (never block startup on internet cert renewal when the active cert is still valid).
- Preserve PKCS#1 (`TraditionalOpenSSL`, `BEGIN RSA PRIVATE KEY`) format and compact JSON (<3.6 KB) in local `/auth` Request #2 responses.
- When updating `custom_components/openix/strings.json`, keep `custom_components/openix/translations/en.json` identical.
