# Openix Operations Guide

This guide covers day-to-day operation, automatic certificate renewal, restart & power-outage recovery, troubleshooting, and rolling a purifier back to stock Winix Smart.

---

## 1. Current Architecture (Home Assistant Integration)

Openix runs completely inside Home Assistant (`custom_components/openix/`, `requirements: []`) with zero external broker or add-on dependencies:

```text
Winix C545(s)  ── TLS 1.2 + strict local mTLS (:8894) ──▶  Home Assistant (Openix Hub)
   ▲                                                           │
   └─ on-demand local HTTPS /auth (:443, pairing only) ────────┘
```

- **Local mTLS MQTT broker:** Listens on TCP port **`8894`** by default (auto-checked free port, well clear of Mosquitto's `1883`/`8883`/`8884`). Enforces TLS 1.2 (`AES128-SHA256:AES256-SHA256`), strict client certificate verification against Home Assistant's 25-year **`Openix Local Device CA`**, OS TCP keepalive (`30 s` idle / `10 s` × `3` probes + `15 s` `TCP_USER_TIMEOUT`), and a **`45 s`** TLS handshake timeout to handle multiple purifiers signing RSA-2048 concurrently (~14.5 s each on `WFM60-SFP201`).
- **On-demand pairing listener:** Local HTTPS `/auth` (`:443` by default) is **closed** during normal operation and opens only while you run **Configure → Pair a New Winix C545 Purifier** (or call `openix.start_pairing`), auto-closing when pairing ends or the window expires.
- **Persistent state storage:** Openix persists certificates in `.storage/openix.certs` and each purifier's last known operating state & power-outage preference in `.storage/openix.device_states`.
- **Zero Winix cloud dependency:** Daily control, telemetry, pairing, and reboots work 100% locally on your LAN. Only broker certificate renewal (every ~30 days) uses HTTPS outbound.

---

## 2. Certificate Lifecycle & Automatic Renewal

Stock Winix C545 firmware requires an **Amazon Root CA 1** RSA-2048 server certificate (`Key Encipherment`). AWS ACM Public ACME certificates are valid for **45 days**.

### How Renewal Works Automatically
1. Openix checks certificate health twice daily (`12 h` interval) and automatically renews **15 days before expiry** (~every 30 days) for both **Quick Setup (Relay)** and **Your Own Domain (AWS ACME)** modes.
2. When a new certificate is issued, Openix verifies the full chain offline (accepting both self-signed and Starfield G2 cross-signed Amazon Root CA 1 roots), saves it to `.storage/openix.certs`, and hot-reloads the local mTLS listener (`async_reload_tls()`). Connected purifiers reconnect automatically within ~15–20 seconds — **zero re-pairing required**.
3. **Offline-first startup:** If Home Assistant boots during an internet outage while the active certificate is still valid, Openix starts the local broker immediately without waiting for internet and retries renewal in the background every **15 minutes** until internet returns.

### Manual Renewal & Switching Modes
- **Force renewal now:** Go to **Settings → Devices & Services → Openix → Configure → Hub Ports & Certificate Status**, check **Renew broker certificate now**, and submit — or call the `openix.renew_certificate` service.
- **Switch domain / certificate mode:** Go to **Configure → Change Domain / Certificate Mode**. Note: changing the broker hostname requires re-pairing purifiers so they connect to the new hostname.

---

## 3. Restarts, Power Outages & Network Blips

- **Home Assistant restarts:** When Home Assistant restarts while purifiers stay powered on, stock C545 firmware reconnects with `A100` only (without immediately re-sending `A210`). Openix restores each purifier's persisted state from `.storage/openix.device_states` the instant it reconnects so entities and cards come back online immediately instead of showing `unknown` / `Offline`.
- **Power outages (purifier cold boot):** Stock C545 hardware always powers back up **Off** (`A02="0"`, `A04="00"`) after losing power, and emits an `A240` version/lifetime packet only on cold boot.
  - Each purifier includes a **Restore after power outage** configuration switch (on by default).
  - When a purifier that was running before the outage cold-boots (`A240` + initial `A210` with `A02="0"`), Openix automatically powers it back on and restores its previous operating mode, fan speed, and PlasmaWave setting.
  - Turning a purifier off manually (via panel or Home Assistant) never triggers restoration, and disabling the per-purifier switch leaves the unit off after power loss.
- **Whole-home power outage (router + HA + purifiers):** Purifiers retry DHCP, NTP (`pool.ntp.org:123`), local DNS, and TLS `:8894` until your router and Home Assistant finish booting. For cold-boot survival during a simultaneous **internet** outage, redirect UDP `:123` (NTP) on your router to a local NTP server on your LAN.
- **Silently unplugged / Wi-Fi drop:** OS TCP keepalive detects dead sockets within ~60 seconds and marks the purifier `unavailable` (`Connected = off`). When it returns, it reconnects cleanly without restarting Home Assistant.

---

## 4. Operating the Stateless Certificate Relay (`relay/`)

If you self-host your own zero-AWS relay (default public relay: `https://openix.15ch.uk`, base domain `ox.15ch.uk`):

### Cloudflare Worker Deployment (`relay/worker/` — Recommended)
- Runs on Cloudflare's free tier (`$0/month`) with zero servers, zero open ports, and zero access to your home network.
- **Required Worker secrets** (uploaded via `wrangler secret put`, never committed):
  - `OPENIX_ACME_DIRECTORY` — your AWS ACM Public ACME directory URL (`PUBLIC`, `RSA_2048`, `Subdomains` enabled, `Wildcards` disabled)
  - `OPENIX_ACME_ACCOUNT_KEY_PEM` — PEM private key of your registered RSA-2048 ACME account
- **Health check:** `GET https://<relay-domain>/health` returns `{"ok": true, "acme_configured": true, ...}`.
- **Subdomain binding:** Each client derives `u-<sha256(ed25519_pubkey)[:12]>.<base_domain>` and signs every CSR request; private keys never leave Home Assistant.
- **Cloudflare Free Universal SSL note:** Use a **1st-level** custom domain (e.g., `openix.example.com`) for the Worker HTTPS endpoint, as Cloudflare's free Universal SSL does not cover 2nd-level subdomains (`cert.ox.example.com`).

### Docker Option (`relay/Dockerfile`)
- Alternative Python `aiohttp` service (`relay/server.py`) if you prefer running behind your own TLS reverse proxy.

---

## 5. Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| **DNS check fails in setup wizard** | Ensure your router / Pi-hole / AdGuard Home has an IPv4 A record `<broker-host> → <HA LAN IP>`. Openix queries your LAN gateway directly to bypass `hassio_dns`'s negative cache. If DNS is only set on an IoT VLAN, check the **split/VLAN DNS** box in the wizard. |
| **Port busy during setup (`8894` or `443`)** | Openix auto-picks a free MQTT port starting at `8894` (avoiding Mosquitto `8883`/`8884`). If port `443` is occupied by another HA add-on during pairing, stop it briefly or change the pairing port under **Hub Ports & Certificate Status**. |
| **Purifier Wi-Fi light keeps blinking after pairing** | Confirm your phone/laptop rejoined home Wi-Fi, the pairing window is still open (`Configure → Pair a New Winix C545 Purifier`), your router DNS resolves `<broker-host>` to HA from the purifier's Wi-Fi/VLAN, and firewall rules allow the purifier's VLAN to reach HA on `:443` (pairing) and `:8894` (MQTT). |
| **Check Filter red light won't clear from HA** | Confirmed read-only on stock C545 firmware (`A211` writes to `A21` are ignored). Press and hold the physical **Filter Reset** pinhole on the purifier for **5 seconds**; Home Assistant immediately receives `A21="0"` and updates filter life to `100%`. |
| **Card shows old UI after an update** | Clear browser cache or pull down to refresh the Home Assistant Companion App to load the latest `/openix_static/openix-card.js?v=...` bundle. |

### Returning a Purifier to Stock Winix Smart
1. Open the official **Winix Smart** app and run normal **Add Device** setup (hold the purifier's Wi-Fi button 3–5 seconds until blinking).
2. Winix Smart overwrites `DP0200` endpoints back to `us.api.winix-iot.com` / AWS IoT `:8883`. Unplugging alone does **not** reset endpoints — they persist across power cycles.
3. Once confirmed online in Winix Smart, remove the unused device from Home Assistant if desired.

---

## 6. Legacy Standalone CLI (`tools/lan/`)

The original single-unit Node.js prototype (`tools/lan/serve.py`, `tools/lan/broker.mjs`, `tools/lan/openix.py`) used during initial protocol verification has been superseded by the self-contained Home Assistant integration and is kept only as a minimal protocol reference.
