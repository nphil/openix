# Openix — Agent & Contributor Guide

## What This Project Is

**Openix** is a self-contained Home Assistant (HACS) integration and stateless certificate relay for 100% local, closed-case control of **Winix C545** air purifiers (I&C Technology `WFM60-SFP201`) over TLS 1.2 + strict local mTLS — without opening the case, flashing firmware, using the Winix Smart app, or creating a Winix account.

## Repository Layout

| Path | Contents |
| :--- | :--- |
| `hacs.json` | HACS integration manifest (`homeassistant >= 2025.2.0`) |
| `custom_components/openix/` | Self-contained HA integration (`requirements: []`): hub, state persistence, reconnect grace & pairing window (`hub.py`), MQTT 3.1.1 & C545 codec (`protocol.py`), in-process TLS 1.2 mTLS MQTT broker with per-purifier operations, OS TCP keepalive & power-outage cold-boot detection (`mqtt_server.py`), on-demand local HTTPS `/auth` (`auth_server.py`), certificate & Local Device CA manager (`certs.py`, `acme.py`), guided `/openix/pair`, `/openix/pair.py` & `/openix/pair.ps1` helpers and the self-advancing pairing wizard (`provisioning.py`, `config_flow.py`), entities (`fan.py`, `switch.py`, `sensor.py`, `binary_sensor.py`), services (`services.yaml`), brand assets (`brand/`), and the Lovelace card (`www/openix-card.js`) |
| `relay/` | Stateless certificate relay for zero-AWS onboarding (`u-<sha256(pubkey)[:12]>.<base_domain>`, private keys never leave HA): zero-dependency Cloudflare Worker (`relay/worker/`) and Docker option (`relay/server.py`) |
| `tests/` | Fast suite with Home Assistant stubbed: codec, loopback TLS 1.2 + mTLS broker, per-purifier operations, certificates, relay, pairing helpers (`pytest`) |
| `tests_ha/` | Suite that runs the integration inside a real Home Assistant test instance (`pytest-homeassistant-custom-component`): entities, single-update operations, reconnect grace, restart, device removal, pairing wizard |
| `README.md` | Public overview, HACS install, 3 cert modes, pairing guide, and card docs |
| `docs/protocol.md` | Verified GEN2 SoftAP (`DP0100`–`DP0400`), local `/auth`, TLS 1.2, and MQTT (`A100`–`A240`/`A211`) wire reference |
| `docs/public-integration-and-firmware.md` | Public onboarding architecture, AWS ACM Public ACME notes, and custom firmware feasibility |
| `docs/operations.md` | Operational notes, certificate renewal, troubleshooting, and recovery |
| `docs/research.md` | Hardware recon, live verification experiments, and prior art |
| `tools/` | Standalone CLI helpers (`softap_provision.py`, `check_broker_tls.py`, `enroll_broker.py`, `lan/`) |

## Verification Commands

```bash
uv run --with pytest --with aiohttp --with cryptography pytest -v tests/
uv run --with pytest-homeassistant-custom-component pytest -q tests_ha
node relay/worker/test_worker.mjs
python3 tools/softap_provision.py --self-test
node --check custom_components/openix/www/openix-card.js
node --check tools/lan/broker.mjs
```

`tests/` must keep passing without Home Assistant installed; anything that needs the real thing (`hub.py`, entities, `config_flow.py`) is tested in `tests_ha/`.

## Release

Bump `version` in `custom_components/openix/manifest.json` and `CARD_VERSION` in `www/openix-card.js`, commit, tag `vX.Y.Z`, push the tag and publish a GitHub release with that tag (HACS installs from releases). The card URL is registered with `?v=<manifest version>`, so a version bump is what refreshes it in browsers.

## Rules & Hygiene

- **Never commit** proprietary APKs, extracted binaries, private keys/certs (`*.pem`, `*.key`), EAB secrets, user tokens, or private home MAC/IP/host details.
- Keep `README.md`, `AGENTS.md`, `docs/operations.md`, `docs/protocol.md`, `docs/research.md`, and `docs/public-integration-and-firmware.md` updated in the same change whenever verified behavior changes.
- Preserve strict mTLS (`CERT_REQUIRED` against `Openix Local Device CA`), OS TCP keepalive, and `ssl_handshake_timeout >= 45 s` (`WFM60-SFP201` takes ~14.5 s for RSA-2048 client signing; 45 s handles concurrent multi-unit reconnects).
- Preserve persisted device state (`openix.device_states`) so `A100`-only reconnects after HA restarts stay online immediately, and preserve offline-first broker startup (never block startup on internet cert renewal when the active cert is still valid).
- Preserve PKCS#1 (`TraditionalOpenSSL`, `BEGIN RSA PRIVATE KEY`) format and compact JSON (<3.6 KB) in local `/auth` Request #2 responses.
- When updating `custom_components/openix/strings.json`, keep `custom_components/openix/translations/en.json` identical.
- **One update per user-level change.** Every command path goes through `OpenixMqttServer._operation` (serialized per purifier, intermediate `A210` echoes held back, one publish at the end) and every step must be confirmed by an `A210`; an unconfirmed step raises `OpenixCommandError` (shown as `HomeAssistantError`). Never skip a command because the saved state already matches: the purifier echoes same-value commands, and that echo is what corrects stale state.
- **No flapping.** Entities stay available through `RECONNECT_GRACE_S` after a link drop and after startup; only the **Connected** sensor follows the socket. Publish a disconnect before awaiting the socket close, and keep socket closes bounded (`SOCKET_CLOSE_TIMEOUT_S`).
- **Fan shape (HomeKit depends on it):** presets are exactly `auto` and `sleep`; fixed speeds are the percentage (4 steps); Sleep reports no percentage.
- Build the new TLS context before stopping the listener on certificate reload, and keep the renewal loop restarting a broker that is down.
- The pairing helpers must stay pure ASCII, dependency-free (stock `python3`, Windows PowerShell 5.1), and must never read, store or transmit a saved Wi-Fi password; Home Assistant never receives the Wi-Fi password.
- The card is built once per config and patched in place (no `innerHTML` re-render on state changes), reports `rows: "auto"` so it sizes itself, uses only Home Assistant theme variables plus its one accent, and opens its details in a native `<dialog>` (the card is a size container, so `position: fixed` would be trapped inside it).
