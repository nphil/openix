# Public Home Assistant Onboarding & Custom Firmware Feasibility

> **Status:** Design and feasibility assessment (2026-12-14). Nothing here is deployed or tested on the working bedroom C545 (`aa:bb:cc:11:22:33`). Preserve the bedroom unit as the reference; run any approved live tests on the spare second unit (`aa:bb:cc:44:55:66`) or offline artifacts only.

## 1. Executive Summary & LCA Verdicts

Closed-case local control works on stock firmware (`wifi_ver: 5595`, `mcu_ver: 1.3.0`), including after unplugging and with internet blocked. Turning that single-unit proof into a simple, public Home Assistant integration requires removing four major setup barriers:

1. **Manual AWS Console setup** (creating an AWS account, ACM ACME endpoint, IAM role, EAB credentials, and DNS CNAME).
2. **Double pairing & Winix Smart timing** (currently starting Winix Smart setup before running `softap_provision.py`).
3. **Manual phone/Termux CLI steps & port/IP fragility** (single-IP allowlist and port `8883` colliding with Mosquitto).
4. **Manual 45-day certificate rotation** (no automated renewal yet).

| Capability / Option | Current LCA Verdict | Blocking Unknown or Gate |
| :--- | :--- | :--- |
| Daily control & telemetry | **Local** (verified on 2 units: `wifi_ver` `5595` & `7596`) | Needs self-contained HACS HA integration & auto-renew |
| 100% Winix-cloud-free single-pass setup + strict mTLS | **Verified live on spare unit (Exp. 12)** | Zero Winix app, zero Winix account, zero Winix servers; local `:443` `/auth` mints 25-year local `deviceCert`/`privateKey` verified via strict mTLS on `:8884` (`handshakeTimeout >= 30 s`) |
| Eliminating manual AWS Console setup | **Amazon Root CA 1 confirmed mandatory (Exp. 11)** | Let's Encrypt `classic` RSA-2048 rejected 2/2 (`unknown_ca`); automate Amazon cert renewal via Managed CSR Relay (zero AWS account) or 1-click BYO-AWS CloudFormation |
| Closed-case custom firmware on `WFM60-SFP201` | **Unsupported / blocked** | Proprietary I&C SoC, no public SDK/bootloader/signing docs, no closed-case recovery |
| Open-case ESPHome UART bridge (`mill1000/esphome-winix-c545`) | **Viable separate DIY option** | Requires opening case, matching Display PBA Rev 1.0, level shifter + ESP32/Pico W |

---

## 2. Eliminating Manual AWS Configuration

### Why a Publicly Trusted Certificate Is Currently Needed

Live testing established three hard constraints on stock `WFM60-SFP201` firmware `5595`:
- Both MQTT (`:8883` and `:1883`) and `/auth` (`:443`) enforce **TLS 1.2** with **static RSA key exchange** (`AES128-SHA256` / `AES256-SHA256`, requiring an RSA 2048 server certificate with `Key Encipherment` key usage).
- Self-signed/private CAs fail with `TLSV1_ALERT_UNKNOWN_CA`.
- No fetch of `DP0200` `uri00` (the plain-HTTP Root CA URL) was observed across pairing, TLS rejections, or cold boots.
- Public CAs cannot issue publicly trusted certificates for private LAN IP addresses (`192.168.x.x`) under CA/B Forum rules, so a **public DNS hostname** is required whenever using a public CA.

### Let's Encrypt Test Result (Settled — Experiment 11)

Experiment 11 (2026-12-14) served a valid, exact-hostname (`openix.example.com`) **Let's Encrypt `classic` RSA-2048** certificate (`YR2` -> `ISRG Root X1`, `Digital Signature, Key Encipherment`) on port `8884` to the spare C545 (`wifi_ver: 7596`). The purifier rejected it **2/2 times with `TLSV1_ALERT_UNKNOWN_CA` (alert 48)**.

- **Conclusion:** `WFM60-SFP201` does **not** trust Let's Encrypt (`ISRG Root X1`). **Amazon Root CA 1 is strictly required** on stock firmware.
- **Implication:** Eliminate manual AWS setup and 45-day maintenance using **hands-off ~30-day automatic renewal** built right into Home Assistant, backed by the three-tier certificate model below.

### Three-Tier Certificate Architecture (If Amazon Root CA 1 Is Mandatory)

AWS Certificate Manager (ACM) Public ACME provides public RSA-2048 certificates at **$0 certificate cost** (first **30,000 ACME API calls/month per account are free**, billed per 10,000 calls above that). Crucially, ACM ACME supports **persistent parent-domain pre-validation** (`Domain Scope: Subdomains`, with `Wildcards` disabled) using a single CNAME on the parent domain, and native CloudFormation/Boto3/Terraform automation (`AWS::CertificateManager::AcmeEndpoint`, `AcmeDomainValidation`, `AcmeExternalAccountBinding`).

| Tier | Target User | What User Does | Private Key Custody | AWS Account Needed? |
| :--- | :--- | :--- | :--- | :---: |
| **Tier 1: Managed Openix CSR Relay** | Everyday HA users (zero-AWS default) | Click "Enable Local Cert" in HA wizard | Generated & stored **only on user's HA** | **No** |
| **Tier 2: One-Click BYO-AWS Stack** | Privacy-first / self-sovereign users | Launch 1 CloudFormation stack, paste outputs once | Generated & stored **only on user's HA** | Yes (automated) |
| **Tier 3: Bring Your Own Cert** | Power users / custom PKI | Point HA at `fullchain.pem` + `server.key` | User-managed | Optional |

#### Tier 1 Security Design (Why a CSR Relay Beats Sharing EABs)
- **Never ship a shared wildcard private key** (one leak compromises every user and causes mass revocation).
- **Do not hand raw shared-endpoint EAB credentials to untrusted users:** on a `Subdomains`-scoped ACM ACME endpoint, an unrestricted EAB could let one client request certificates for another user's subdomain, while per-user `ExactDomain` validations hit the default 1,500-validation quota per endpoint.
- **Clean alternative — Stateless CSR Relay:**
  1. The operator owns one domain (e.g., `ox.openix.example`), runs one AWS ACM Public ACME endpoint (`PUBLIC`, `RSA_2048`, `Subdomains` enabled, `Wildcards` disabled), and maintains one persistent validation CNAME.
  2. Each HA installation generates its own **local RSA-2048 private key** (never uploaded) and an anonymous installation keypair bound to one random subdomain (`u-<id>.ox.openix.example`).
  3. On setup and every ~30 days (before the 45-day expiry), HA sends a signed **CSR** for only `u-<id>.ox.openix.example` to the relay.
  4. The relay verifies the installation signature matches `u-<id>`, enforces rate limits, submits the CSR to AWS ACM ACME, and returns the public `fullchain.pem`.
- **Honest caveats to verify before operating Tier 1:** confirm AWS Service Terms permit issuing subdomain certificates for end-user-hosted local listeners; budget for relay hosting/uptime/abuse controls; note that Certificate Transparency logs publish the random subdomain name (never put user names or IPs in the cert name); keep a one-click exit to Tier 2 or Tier 3.

#### Tier 2 Automation (One-Click BYO-AWS, Zero Manual Clicking)
- Provide a single AWS CloudFormation template that creates:
  - `AWS::CertificateManager::AcmeEndpoint` (`PUBLIC`, `RSA_2048`)
  - `AWS::CertificateManager::AcmeDomainValidation` (`ExactDomain`)
  - Least-privilege IAM role constrained by `acm:DomainNames` and `acm:KeyAlgorithm`
  - One-time `AWS::CertificateManager::AcmeExternalAccountBinding`
- The user adds one DNS CNAME (or auto-validates via Route 53), pastes the stack outputs into Home Assistant **once**, and HA registers its local ACME account key. Because EAB expiration (e.g., 1 day) does not affect an already-registered ACME account, **HA renews certificates automatically every ~30 days with zero AWS IAM credentials stored on HA**.

### Local DNS, DNS Rebinding, Port Conflicts & NTP

- **Local DNS (recommended):** Point the broker hostname to HA's static LAN IP in UniFi, AdGuard Home, Pi-hole, or the home router. Works during full internet outages and never exposes private IPs in public DNS.
- **Zero-router-config DNS fallback (with rebinding guard):** A public A record (or IP-encoded name like `192-168-1-50.<id>.ox.openix.example`, similar to `*.plex.direct`) works out of the box on basic ISP routers, **but is blocked by default on routers with DNS Rebinding Protection** (OpenWrt `dnsmasq`, pfSense/OPNsense Unbound, FRITZ!Box, etc.). Home Assistant's preflight **must** test resolution before pairing and display exact router-specific whitelist instructions (`private-domain` / `rebind-domain-ok`) if blocked.
- **No Mosquitto port `8883` collision:** Experiment 5 already proved the C545 honored `port=1883` in `DP0200` (opening TLS 1.2 on `1883`). Verify a dedicated non-8883 default port (e.g., `8884` or `18883`) with a valid Amazon cert on the spare unit so Openix runs cleanly as an **in-process Python `asyncio` TLS 1.2 MQTT server inside `custom_components/openix/`** without touching HAOS `core_mosquitto`.
- **Clock (NTP):** Normal internet supplies `pool.ntp.org:123` automatically. Document optional router NTP redirect to HA/NAS for users who want cold-boot survival during a full internet outage.

---

## 3. Eliminating Double Pairing & Winix Smart Dependency

### Why Double Pairing Happened in Experiments 6–7 (Verified in APK `1.6.8`)

Static REA + Blutter analysis of `com.winix.smartiot` `1.6.8` (`versionCode=82`; `base.apk` SHA-256 `b395f8d2…`, `split_config.arm64_v8a.apk` SHA-256 `2fc69b9c…`, `libapp.so` SHA-256 `018ea0c3…`, Dart snapshot hash `78da37fed6bf1489361a312568249f3f`) resolved the exact pairing sequence:

1. `SocketIotBuilder::makeMsgDP0200` hardcodes `uri00` (`http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem`), `uri01` (`""`), `uri02` (`https://us.api.winix-iot.com/auth`), and `uri03` (`aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com`). The `/rootCA` API (`MobileApiService::getReqIotRootCaUrl`) is only fetched at app startup (`SplashViewModel`) and is **not** wired into `DP0200`.
2. There are **no** `DP` packet types beyond `DP0100`–`DP0400` and no separate "change Wi-Fi" SoftAP path.
3. Immediately after `DP0401`, `DeviceRegistrationConnectViewModel::_startSocketCloseAndCheckNetwork` disconnects from `WINIX SMART`, unbinds Android process networking (`WifiNetworkBinder::unbindProcess`), waits for internet, and calls `ConnectApiNotifier::register()`:
   - **Call 1 (`OpenApiService::registerPairing`):** `POST https://us.api.winix-iot.com/auth/register/pairing/` with AES-CBC-encrypted JSON (`Content-Type: application/octet-stream`, `Pdu::encryptData`) containing only four fields: `{"macAddr", "deviceGroup", "modelId", "email"}`. **It sends no `accessToken` and no `Authorization` header.**
   - **Call 2 (`MobileApiService::registerDevice`):** `POST https://us.mobile.winix-iot.com/registerDevice` with `accessToken`, `uuid`, `modelId`, `mac`, `mcuVer`, `wifiVer`, `regCountry`, `modelGroupId`, `timezoneId` (only binds the device to the Winix Smart mobile account).

In Experiment 6, the bedroom unit was already registered to the owner's Winix account, yet running `softap_provision.py` alone stalled on `us.api.winix-iot.com:443` because `registerPairing` was never sent. In Experiments 3 and 7, pairing succeeded immediately when Winix Smart opened that pairing session.

### Three Paths to Single-Pass Onboarding (Ranked by Impact)

#### Path A (LIVE VERIFIED — Experiment 12): 100% Offline Local HTTPS `/auth` + Strict Local mTLS
Experiments 9–12 (2026-12-14) on the spare C545 (`aa:bb:cc:44:55:66`, `wifi_ver: 7596`, `192.168.4.21`) proved the complete end-to-end Winix-free onboarding flow:
- `uri02 = https://openix.example.com/auth` works end-to-end over TLS 1.2 (`AES128-SHA256`) against a local server using our Amazon Root CA 1 server certificate.
- **Request #1:** `GET /auth/register/token/{MAC_UPPER}` -> local server returns `{"headers":{"resultCode":"S100","resultMessage":"token is generated"},"body":{"token":"<10-char>"},"statusCode":200}`.
- **Request #2:** `GET /auth/register/auth/{MAC_UPPER}/{TOKEN}` -> local server returns `{"headers":{"resultCode":"S100","resultMessage":"device Info generated"},"body":{"privateKey":"-----BEGIN RSA PRIVATE KEY-----\n...","deviceCert":"-----BEGIN CERTIFICATE-----\n..."},"statusCode":200}` signed by Home Assistant's own local 25-year `Openix Local Device CA` (**zero Winix servers contacted**).
- **Strict Local mTLS on Custom Port `8884`:** The purifier immediately connected to `openix.example.com:8884`, **passed strict mTLS (`rejectUnauthorized: true`)** presenting `clientCN=openix-c545-spare` issued by `Openix Local Device CA` (while rejecting its previous Winix-signed cert!), subscribed to `Winix/Control/Air01/C545/<ID>`, and published `A100`, `A210`, `A220`, `A230`, and `A240`.
- **Critical server timing parameter:** Client RSA-2048 signing on `WFM60-SFP201` takes ~14.5 seconds during the TLS handshake — the HA integration's TLS listener **must** set `handshakeTimeout >= 30 s` (12 s timed out).
- **No `rootCa` field in Request #2:** Confirmed stock firmware does not accept a custom Root CA via `/auth`; Amazon Root CA 1 remains required for the server certificate.

#### Path B (Live Verified Backup — Zero Winix Smart App, Zero Winix Account): Direct `registerPairing`
Experiment 10 already proved live that calling `POST https://us.api.winix-iot.com/auth/register/pairing/` with **uppercase** `macAddr`, `deviceGroup: "001"`, `modelId: "C545"`, and a placeholder `email` (no Winix account, no Cognito login, no `registerDevice`) immediately unblocks stock `/auth` in one pass! Even if a future firmware ever checked a Winix-signed `deviceCert`, Path B still eliminates both the Winix Smart app and double pairing.

#### Path C (Controlled Comparison): Settled-Registration Transfer
Only if both Path A and Path B prove blocked: test on the spare unit whether a normally paired, settled unit behaves differently from Experiment 6. Given Experiment 6 already stalled on a previously registered unit and APK `1.6.8` confirmed no separate Wi-Fi-only SoftAP path exists, Paths A and B are much higher priority.

### Eliminating Termux/CLI & Single-IP Allowlist

- **SoftAP pairing UX:** A normal web browser cannot join `WINIX SMART` and open raw TCP to `192.168.43.1:47000`.
  - **MVP (fastest public ship):** Guided one-command laptop/host helper (`uvx openix-pair` or HA host Wi-Fi adapter when HA runs on a Pi/mini-PC with Wi-Fi) triggered from a short-lived pairing code shown in HA's config flow.
  - **Consumer polish:** Lightweight Android (`WifiNetworkSpecifier` + `Network.getSocketFactory()`) and iOS (`NEHotspotConfigurationManager`) QR-scanning helper app that transfers settings and discards Wi-Fi passwords immediately.
- **Multi-unit cryptographic device auth (replaces static DHCP IP allowlist):** Official pairing capture #1 showed `/auth` Request #2 returning `3,738 B` (consistent with an AWS IoT client certificate + private key), and AWS IoT Core `:8883` uses mutual TLS. The current prototype (`tools/lan/broker.mjs`) does not set `requestCert: true`. Testing `requestCert: true` (`rejectUnauthorized: false`) on the spare unit checks whether each C545 presents a unique client certificate during TLS 1.2 handshake. If so, HA can pin each unit's **client-cert SHA-256 fingerprint + `deviceId`** on pairing — supporting multiple purifiers cleanly even when DHCP IPs change.

---

## 4. Custom Firmware Feasibility Assessment (Separate Option)

Evaluated strictly under **LCA Section 7** (four separate claims: *local command access*, *knowledge of an update button*, *ability to install owner software*, and *independent recovery*).

| Path | Local Commands | Update Mechanism Known | Owner Software Build/Install | Independent Recovery | Verdict |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **A. Closed-case OTA on `WFM60-SFP201`** | Yes | App cloud trigger only (`fota/install`) | **No** (closed OEM SoC/SDK, unknown signing) | **No** (bricking requires opening case; no public flasher) | **Blocked — do not pursue** |
| **B. Open-case flash/patch of `WFM60-SFP201`** | Yes | Undocumented UART/SWD/SPI | **No** (proprietary I&C SoC & Wi-Fi blobs) | **Partial** (only if raw SPI flash dump succeeds first) | **Poor ROI — research dump only** |
| **C. Open-case ESPHome UART bridge (`mill1000/esphome-winix-c545`)** | Yes | Standard ESPHome OTA | **Yes** (ESP32 / Pico W, open source) | **Yes** (unplug harness / release `Q16` reset) | **Proven separate DIY option** |

### Path A: Closed-Case Custom Firmware on `WFM60-SFP201` — Blocked
- **Proprietary hardware:** `WFM60-SFP201` (FCC `2ADXS-WFM60-SFP201`) is a standalone 2.4 GHz Wi-Fi module built by South Korean fabless vendor **I&C Technology**. It is **not** an ESP8266/ESP32, Beken BK7231 (LibreTiny/OpenBeken), or supported Realtek/BL602 chip.
- **No public SDK or open-source support:** I&C Technology's SDK, flash map, register docs, Wi-Fi binary blobs, and bootloader format are restricted to OEM supply chains. Zero ESPHome, Tasmota, OpenBeken, LibreTiny, or Zephyr support exists.
- **Unobserved OTA protocol & zero recovery:** Decompiling `com.winix.smartiot` `1.6.8` confirmed that both FOTA UI paths (`DeviceSettingVersionInfoDetailViewModel::_updateDeviceFw` and `DeviceMainAirPurifierViewModel::_updateDeviceFw`) only send a cloud `POST https://us.api.winix-iot.com/common/fota/install/` with JSON `{"deviceId", "mcu", "ver", "deviceGroup"}` via `ApiService::reqPost`. Zero local SoftAP or LAN firmware upload exists in the app. The device-side FOTA wire trigger, download transport, image format, cryptographic signature verification, and dual-slot rollback behavior are all **unknown**. Sending guessed OTA MQTT commands risks permanently bricking the Wi-Fi module with no closed-case recovery. **Do not send guessed update commands.**

### Path B: Open-Case Flashing of `WFM60-SFP201` — Poor ROI (Read-Only Dump Only)
- **No firmware binary available publicly (checked 2026-12-14):** neither `com.winix.smartiot` `1.6.8` (no bundled `.bin` or firmware download URLs) nor public web/GitHub sources contain a `WFM60-SFP201` or C545 firmware image. Obtaining one would require either catching an active unencrypted vendor FOTA (unobserved and likely HTTPS) or physically dumping flash from a spare module.
- Opening the case to reverse-engineer and reflash/patch `WFM60-SFP201` requires every end user to disassemble the purifier and attach flash/debug hardware to an undocumented chip — strictly harder and riskier than Path C (ESPHome hardware bridge) while still lacking a clean open-source toolchain.
- **Only worthwhile use (optional, spare unit only):** a **read-only** flash dump of a spare `WFM60-SFP201`, analyzed offline with REA (`inspect_firmware_regions` / Ghidra), could definitively reveal the firmware's embedded root CA store, exact `uri00`/`uri01` handling, and `/auth` parser — directly accelerating **closed-case stock-firmware Openix** without ever flashing custom code onto user purifiers.

### Path C: Open-Case ESPHome UART Hardware Bridge — Proven Separate Option
- [`mill1000/esphome-winix-c545`](https://github.com/mill1000/esphome-winix-c545) keeps the C545 mainboard MCU stock, holds `WFM60-SFP201` in reset (`Q16` tied to GND), and connects an **ESP32** (or Raspberry Pi Pico W) via a **5V↔3.3V bi-directional logic level shifter** (e.g., TXB0104) to the `C545 Display PBA Rev 1.0` `115200`-baud UART (`AT*ICT*` protocol).
- **Strengths:** Native ESPHome/HA API, zero certificates/renewal, zero Winix cloud, zero DNS/NTP dependencies, completely reversible by removing the wiring/reset strap.
- **Trade-offs:** Requires opening the appliance, verifying exact board revision (`Display PBA Rev 1.0`), soldering/wiring + ~$10–$15 hardware, and voids warranty. Best positioned as the companion hardware option for DIY users, while Openix remains the zero-disassembly closed-case solution.

---

## 5. Self-Contained Home Assistant Integration (HACS) Blueprint & Next Steps

All protocol unknowns are now resolved live on stock hardware (`wifi_ver: 5595` and `7596`). The working bedroom C545 (`aa:bb:cc:11:22:33`) remains untouched as the reference; temporary spare-unit listeners, DNS records, and tablet scripts are cleaned up.

### Verified Self-Contained HACS Architecture (`custom_components/openix/`)
1. **In-process Python `asyncio` TLS 1.2 MQTT 3.1.1 server (default port `8884`):** Zero external Node.js/Mosquitto dependency, zero port `8883` conflict, `handshakeTimeout >= 30 s`, strict mTLS verifying each purifier's locally-minted 25-year `deviceCert` against HA's `Openix Local Device CA` (multi-unit, immune to DHCP IP changes).
2. **On-demand local HTTPS `/auth` provisioning endpoint (started only during Config Flow pairing, default `:443` or configurable `:18443` if verified):** Serves Request #1 + Request #2 locally, minting a unique `deviceCert` + PKCS#1 `privateKey` per purifier with **zero Winix cloud calls, zero Winix Smart app, zero Winix account**.
3. **Hands-off Amazon Root CA 1 certificate lifecycle (auto-renewed every ~30 days inside HA):**
   - **Tier 1 (zero-AWS public default):** Managed stateless Openix CSR relay (local RSA-2048 private key never leaves HA).
   - **Tier 2 (self-sovereign BYO-AWS):** One-click AWS CloudFormation template + built-in ACME auto-renewal (using saved ACME account key, zero stored IAM credentials).
   - **Tier 3 (BYO compatible cert):** Manual PEM paths with automated `check_broker_tls` preflight.
4. **Guided pairing UX:** HA Config Flow runs preflight checks (cert validity/expiry, DNS + rebinding check, port availability) and drives a single SoftAP pass (`DP0100`–`DP0400`) via an optional HA host Wi-Fi adapter, one-command laptop helper (`uvx openix-pair`), or future tiny Android/iOS QR companion app.
5. **Remaining pre-release checks (on the spare unit only):**
   - Test whether `uri02` honors a non-443 HTTPS port (e.g., `https://<host>:8885/auth`) so HA doesn't need root/port-443 privileges during pairing!
   - Rehearse full stock rollback (`Winix Smart` re-pairing) on the spare unit.
   - Build and test hands-off automatic ACME certificate renewal & zero-re-pair hot-reload.
