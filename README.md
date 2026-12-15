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
- **Low-Latency Local Push & Outage Resilience:** Measured ~100 ms command-to-confirmation round-trip over local mTLS, instant state restoration across Home Assistant restarts (even on `A100`-only reconnects), offline-first broker startup, OS TCP keepalive dead-socket detection, and optional automatic power-outage resume.
- **No Flapping:** A change that needs several steps on the purifier (power on → Manual → High) reaches Home Assistant as **one** state update, and a purifier that drops off for a moment (Wi-Fi blip, certificate renewal, Home Assistant restart) keeps its last state for up to 90 seconds instead of flipping to `unavailable`. Dashboards and Apple Home tiles stay steady.
- **Multi-Unit Hub:** Run 1, 3, or more C545 purifiers on one Home Assistant hub — each authenticated with its own 25-year local mTLS client certificate.
- **Three Flexible Certificate & Domain Options:**
  1. **Quick Setup (Zero AWS / Zero Domain):** Free automatic subdomain via the stateless Openix certificate relay (`https://openix.15ch.uk`). Your private key is generated and kept **strictly inside your Home Assistant** — it never leaves your network.
  2. **Your Own Domain (Automatic AWS ACM Public ACME):** Bring your own domain and free AWS ACM Public ACME endpoint. Openix mints and auto-renews certificates every 30 days inside Home Assistant.
  3. **Your Own Domain (Bring Your Own Certificate):** Supply your own Amazon Root CA 1 RSA-2048 certificate chain and key; Openix validates C545 compatibility offline.
- **Bundled Dashboard Card:** Auto-registered Winix C545 card with the unit's air quality light (blue / amber / red), airflow that speeds up with the fan, PlasmaWave shimmer, filter life, and instant taps. Compact on phones, follows your Home Assistant theme.
- **Apple Home Ready:** Each purifier can appear in HomeKit as a real air purifier (Auto/Manual, four speed stops, Sleep, filter life) — see [Apple Home (HomeKit)](#apple-home-homekit).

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

You need a **Mac, Windows or Linux computer with Wi-Fi** for about a minute per purifier. Nothing gets installed on it. (A phone cannot do this step: phone browsers are not allowed to talk to the purifier's setup Wi-Fi.)

1. In Home Assistant, go to **Settings → Devices & Services → Openix → Configure → Pair a New Winix C545 Purifier**. A waiting screen opens with one command for Mac / Linux and one for Windows, plus a link to a page with copy buttons and a live checklist.
2. Paste the command into a terminal on the computer **while it is still on your home Wi-Fi**. It downloads a small helper (plain Python on Mac / Linux, PowerShell on Windows) and waits for you.
3. Hold the **Wi-Fi** button on the purifier for 3 seconds until its light blinks, then join the Wi-Fi network whose name starts with **`WINIX SMART`** on the computer. The helper notices and carries on by itself.
4. Pick your home 2.4 GHz Wi-Fi (press Enter if it is the one offered) and type its password. The password goes straight from the computer to the purifier; Home Assistant never sees or stores it.
5. That's it. The computer hops back to your home Wi-Fi on its own, the helper tells you when the purifier has reached Home Assistant (usually 20–35 seconds), and the Home Assistant screen moves on by itself so you can **name the purifier and pick its room**. Then pair another one or finish.

Hidden network, or the list does not show yours? Choose `0) My network is not listed` and enter the name and the router's MAC address. The purifier only supports 2.4 GHz Wi-Fi.

> **Note on ports:** Openix automatically picks a free local mTLS MQTT port (default `8894`, well clear of Mosquitto's `1883`/`8883`/`8884`) and pre-checks both ports before setup finishes. During the temporary pairing window, Openix listens on TLS port `443` by default (configurable under **Hub Ports & Certificate Status**) and closes automatically once you finish pairing.

---

## Entities Created per Purifier

| Domain | Entity | Notes |
| :--- | :--- | :--- |
| `fan` | *(Purifier)* | Power, 4 speeds (`Low`, `Medium`, `High`, `Turbo` = 25 / 50 / 75 / 100 %), presets (`Auto`, `Sleep`). In Auto the percentage shows the speed the purifier picked; a fixed speed has no preset. |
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

## Winix C545 Dashboard Card

Openix automatically serves and registers `openix-card` in Lovelace storage mode — no manual resource setup needed!

Add it from the visual card picker (**Openix Air Purifier**) or in YAML:

```yaml
type: custom:openix-card
entity: fan.bedroom_air_purifier
name: Bedroom Purifier     # optional, defaults to the device name
finish: white              # "white" (C545) or "charcoal"
show_filter: true          # filter life row
show_plasmawave: true      # PlasmaWave switch row
```

- One row of modes: **Auto, Sleep, Low, Med, High, Turbo**. In Auto, a small dot marks the speed the purifier is running at.
- Air quality, filter life (turns amber at 10 %, red with **Replace** when due) and the PlasmaWave switch sit next to the illustration.
- Tap the illustration for details: connection, sensor readings, filter hours, response time, firmware, and the **Turn back on after a power cut** switch.
- The card sizes itself to its content (`rows: auto` in section dashboards), so cards never overlap. If you set a fixed `rows` value for the card in an older dashboard, remove it.
- Finds the purifier's other entities by itself, also after you rename them.

---

## Apple Home (HomeKit)

Home Assistant's **HomeKit Bridge** can show each purifier as a real **Air Purifier** accessory instead of a fan: power, Auto / Manual, a speed slider with four stops (Low, Medium, High, Turbo), a Sleep switch, and filter life with a "change filter" alert.

The air purifier type and the filter links can only be set in YAML, so add a small dedicated bridge to `configuration.yaml`, restart Home Assistant, then add the bridge in the Home app with the pairing code shown under **Notifications**:

```yaml
homekit:
  - name: Air Purifiers
    port: 21090            # any free port
    mode: bridge
    filter:
      include_entities:
        - fan.bedroom_air_purifier
    entity_config:
      fan.bedroom_air_purifier:
        type: air_purifier
        linked_filter_change_indication_binary_sensor: binary_sensor.bedroom_air_purifier_filter_replacement
        linked_filter_life_level_sensor: sensor.bedroom_air_purifier_filter_life
```

Repeat the two entity blocks for every purifier. Good to know:

- Apple Home has no named speeds: the slider snaps to 25 / 50 / 75 / 100 %, which are Low / Medium / High / Turbo.
- Air quality is not shown in Apple Home. HomeKit Bridge only accepts a PM2.5 particle reading, and the C545 reports Good / Fair / Poor from an odor sensor.
- A command from Apple Home is confirmed by the purifier in about a tenth of a second, and Openix reports each change once, so tiles do not flicker.

---

## Removing a Purifier

Unplug the purifier (or pair it somewhere else), wait until its **Connected** sensor turns off, then delete the device under **Settings → Devices & Services → Openix**. Home Assistant refuses to delete a purifier that is still connected, because it would simply reconnect and come back.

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
