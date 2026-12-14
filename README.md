<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="custom_components/openix/brand/dark_logo@2x.png" />
    <source media="(prefers-color-scheme: light)" srcset="custom_components/openix/brand/logo@2x.png" />
    <img alt="Openix" src="custom_components/openix/brand/logo@2x.png" width="420" />
  </picture>
</p>

<h3 align="center">100% Local Home Assistant Integration for Winix C545 Air Purifiers</h3>

<p align="center">
  Control your Winix C545 locally over TLS 1.2 + mTLS — <strong>without opening the case, flashing firmware, using the Winix Smart app, or creating a Winix account.</strong>
</p>

---

## Highlights

- **Zero Winix Cloud & Zero Winix Account:** Pair fresh or existing Winix C545 purifiers directly to Home Assistant in one guided pass. Works completely offline on your LAN (even with internet blocked).
- **Zero External Dependencies:** Pure-Python in-process TLS 1.2 mTLS MQTT 3.1.1 broker and on-demand local `/auth` server (`requirements: []` in `manifest.json`).
- **Low-Latency Local Push & Outage Resilience:** Measured ~111 ms command-to-confirmation round-trip over local mTLS, instant state restoration across Home Assistant restarts (even on `A100`-only reconnects), offline-first broker startup, OS TCP keepalive dead-socket detection, and optional automatic power-outage resume.
- **Multi-Unit Hub:** Run 1, 3, or more C545 purifiers on one Home Assistant hub — each authenticated with its own 25-year local mTLS client certificate.
- **Three Flexible Certificate & Domain Options:**
  1. **Quick Setup (Zero AWS / Zero Domain):** Free automatic subdomain via the stateless Openix certificate relay (`https://openix.15ch.uk`). Your private key is generated and kept **strictly inside your Home Assistant** — it never leaves your network.
  2. **Your Own Domain (Automatic AWS ACM Public ACME):** Bring your own domain and free AWS ACM Public ACME endpoint. Openix mints and auto-renews certificates every 30 days inside Home Assistant.
  3. **Your Own Domain (Bring Your Own Certificate):** Supply your own Amazon Root CA 1 RSA-2048 certificate chain and key; Openix validates C545 compatibility offline.
- **Bundled Animated Lovelace Card:** Auto-registered hardware-accurate Winix C545 card with live Air Quality LED (Blue / Amber / Red), airflow ribbons scaled by fan speed, PlasmaWave shimmer, HEPA filter gauge, and optimistic zero-lag controls.

---

## Why an Amazon Root CA 1 Certificate?

Stock Winix C545 (`WFM60-SFP201`) firmware hardcodes **Amazon Root CA 1** as its trusted TLS root and requires static RSA-2048 (`Key Encipherment`, TLS 1.2 `AES128-SHA256`). Let's Encrypt and self-signed server certificates are rejected by stock firmware (`TLSV1_ALERT_UNKNOWN_CA`).

Openix solves this cleanly:
- **Quick Setup** uses a tiny stateless CSR relay backed by AWS ACM Public ACME so you get a valid Amazon Root CA 1 certificate automatically with zero AWS account setup.
- Or use **Your Own Domain** with AWS ACM Public ACME (free public certs, $0/month) or your own certificate.
- Certificates auto-renew automatically 15 days before expiry with zero re-pairing.

---

## Installation (HACS)

1. Open **HACS** in Home Assistant → **Integrations** → `⋮` menu → **Custom repositories**.
2. Add `https://github.com/nphil/openix` with category **Integration**.
3. Click **Download** on **Openix**, then restart Home Assistant.
4. Go to **Settings → Devices & Services → Add Integration → Openix**.

---

## Initial Hub Setup (3 Minutes)

1. **Choose your Certificate & Domain mode:**
   - **Quick Setup (Recommended):** Click submit to automatically receive your unique `u-<id>.ox.15ch.uk` Amazon Root CA 1 certificate.
   - **Your Own Domain (AWS ACME):** Enter your hostname (e.g., `openix.yourdomain.com`), AWS ACM ACME directory URL, and one-time EAB credentials.
   - **Your Own Domain (Manual Cert):** Enter your hostname and paste your `fullchain.pem` and RSA-2048 private key.
2. **Add one local DNS record in your router** (UniFi, Pi-hole, AdGuard Home, pfSense, etc.):
   ```text
   <your-broker-hostname>  →  <your Home Assistant LAN IP>
   ```
   Openix automatically checks DNS right inside the wizard and confirms when it resolves!

---

## Guided Purifier Pairing (No Winix App, Nothing to Install)

Repeat for as many C545 purifiers as you own using any **Mac, Windows, or Linux computer with Wi-Fi** (phone browsers cannot open raw TCP connections to the purifier's setup hotspot):

1. In Home Assistant, go to **Settings → Devices & Services → Openix → Configure → Pair a New Winix C545 Purifier**.
2. While on your home Wi-Fi, save the pre-configured zero-install helper shown by the wizard:
   - **Mac / Linux (Terminal):** `curl -fsSL http://<your-ha>/openix/pair.py -o openix_pair.py`
   - **Windows (PowerShell — no Python required):** `irm http://<your-ha>/openix/pair.ps1 -OutFile openix_pair.ps1`
3. Hold the **Wi-Fi** button on your Winix C545 for 3 seconds until the light blinks.
4. Connect your computer to the **`WINIX SMART`** Wi-Fi network and run:
   ```bash
   # Mac / Linux:
   python3 openix_pair.py

   # Windows PowerShell:
   powershell -ExecutionPolicy Bypass -File .\openix_pair.ps1
   ```
   The helper automatically detects your purifier's MAC address, scans nearby 2.4 GHz Wi-Fi networks, lets you pick yours from a numbered list, and sends your local Home Assistant endpoints.
5. Reconnect your computer to home Wi-Fi. Within ~20–35 seconds, the purifier downloads its 25-year local mTLS certificate from Home Assistant, turns its Wi-Fi light solid, and appears automatically in Home Assistant!

> **Note on ports:** Openix automatically picks a free local mTLS MQTT port (default `8894`, well clear of Mosquitto's `1883`/`8883`/`8884`) and pre-checks both ports before setup finishes. During the temporary pairing window, Openix listens on TLS port `443` by default (configurable under **Hub Ports & Certificate Status**) and closes automatically once you finish pairing.

---

## Entities Created per Purifier

| Domain | Entity | Notes |
| :--- | :--- | :--- |
| `fan` | *(Purifier)* | Power, 4 speeds (`Low`, `Medium`, `High`, `Turbo`), presets (`Auto`, `Sleep`, `Manual`) |
| `switch` | **PlasmaWave** | Toggle Winix PlasmaWave ionization |
| `switch` | **Restore after power outage** | Automatically resumes the purifier's previous mode/speed after a power outage cold boot (configuration, default on) |
| `sensor` | **Air quality** | `Good`, `Fair`, `Poor` (matches front/top LED indicator) |
| `sensor` | **Filter life** | Remaining HEPA filter lifetime (`%`) |
| `sensor` | **Air quality sensor** | Raw particle/odor sensor reading (`S08`) |
| `sensor` | **Ambient light** | Raw ambient light sensor reading (`S14`, diagnostic) |
| `sensor` | **Filter hours** | Cumulative filter operating hours (`A21`, diagnostic) |
| `binary_sensor` | **Filter replacement** | Problem alert when operating hours reach rated lifetime |
| `binary_sensor` | **Connected** | Local mTLS session connectivity (diagnostic) |

---

## Animated Winix C545 Dashboard Card

Openix automatically serves and registers `openix-card` in Lovelace storage mode — no manual resource setup needed!

Add it from the visual card picker (**Openix Air Purifier**) or in YAML:

```yaml
type: custom:openix-card
entity: fan.winix_c545_xxxx
name: Bedroom Purifier
finish: white   # "white" (authentic C545) or "charcoal"
show_filter: true
```

- Automatically discovers sibling entities (`PlasmaWave`, `Air quality`, `Filter life`, diagnostics, firmware) from the same device.
- Live AQI LED glow, speed-scaled airflow ribbons, PlasmaWave ion shimmer, optimistic instant taps, and a mobile-native diagnostics sheet.

---

## Self-Hosting the Certificate Relay (Optional)

Want to run your own zero-AWS relay for family or friends on your own domain? Two self-contained, stateless options are included in [`relay/`](relay/):
- **Cloudflare Worker (`relay/worker/` — recommended):** Zero-dependency ES module running on Cloudflare's free tier (`$0/month`) with zero servers, zero open ports, and automatic custom-domain TLS (`wrangler.toml`).
- **Docker Container (`relay/Dockerfile`):** Lightweight Python `aiohttp` container if you prefer self-hosting behind your own reverse proxy.

In both deployments, each client's subdomain (`u-<sha256(pubkey)[:12]>.<base_domain>`) is cryptographically bound to its Ed25519 public key — no user database and no user private keys ever touch the relay.

---

## Documentation & Tests

- [Protocol Reference](docs/protocol.md) — Verified GEN2 SoftAP (`DP0100`–`DP0400`), local `/auth`, TLS 1.2, and MQTT (`A100`–`A240`/`A211`) wire formats
- [Public Integration & Firmware Assessment](docs/public-integration-and-firmware.md) — Architecture rationale, AWS ACM Public ACME notes, and custom firmware feasibility
- [Research Log](docs/research.md) — Hardware recon and verification experiments
- [Operations Guide](docs/operations.md) — Certificate lifecycle, troubleshooting, and recovery

Run the automated test suite locally:

```bash
uv run --with pytest --with aiohttp --with cryptography pytest -v tests/
node relay/worker/test_worker.mjs
python3 tools/softap_provision.py --self-test
node --check custom_components/openix/www/openix-card.js
```

## License

MIT — see [LICENSE](LICENSE).
