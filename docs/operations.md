# Openix: running, recovering and simplifying the C545 setup

**Already paired? Do not start setup again.** On the server, as the user running the listener:

```sh
cd ~/openix
python3 tools/lan/openix.py status
```

`status` reads the last full device report; check `reported` (UTC). It does not cause a fresh poll. After a listener restart the C545 can send only its connection announcement. If it says it is waiting for a report, make one reversible change on the panel, then check again. `help` lists allowed commands when the listener is running. A command waits five seconds for a new matching report. A timeout is an unknown result, **not** permission to repeat the command.

**Moving between Cody workspaces:** `openix-lan` was registered as a persistent service from the **Homelabber** workspace, not from Openix. Service listings are project-scoped. Try the read-only command above first: an empty service list in Openix does not mean it is down. Check service status from the originating workspace before considering a restart. Do not start a duplicate or delete the socket. The saved code, dependency lockfile, certificate order and ACME account live outside chat storage. The service is not an installed system startup job.

## What is running

One US C545 with WFM60-SFP201 Wi-Fi firmware 5595 and controller 1.3.0 was verified on December 14, 2026. No case opening, new firmware, Home Assistant integration or change to production MQTT was involved. The second unit was not migrated.

```text
Panel inputs and readings  →  C545  ⇄  local TLS messaging server  ⇄  owner's local command tool
                               │         openix.example.com:8883         private Unix socket
                               └─ LAN DNS and time at startup
```

- **Network:** the C545 initiates the session. Local DNS resolves `openix.example.com` to `192.168.1.10`. The local network service record “Openix bedroom MQTT test” tracks TCP 8883 there. This is not an HTTPS site, Caddy route, public port or AWS IoT broker. The public DNS validation entry proves control of the certificate name; it does not route traffic. Do not delete either record while in use.
- **Host:** local host service `openix-lan` runs [serve.py](../tools/lan/serve.py) and [broker.mjs](../tools/lan/broker.mjs). Requirements: Linux with libseccomp, Python 3, Node 22.19+ and npm. The launcher denies outbound `connect` and `io_uring_setup` calls. The listener accepts just `192.168.4.20`, not the former tablet or gateway test clients. This address check is not cryptographic device authentication. Verify the DHCP mapping against the [fleet table](research.md#target-hardware--fleet) before restarting; don't give the address to another device. No unattended host restart or renewal is configured.
- **Control:** [openix.py](../tools/lan/openix.py) talks to `~/.local/share/openix/control.sock` inside a private directory. It does not need AWS, the tablet, Winix credentials or the Wi-Fi password. No saved traffic is needed. A disconnect clears the in-memory state and cancels any unconfirmed command. After a power interruption the radio can reconnect with the fan **off**. Don't automatically restore the motor from cached state.
- **Readings:** power, mode, fan, PlasmaWave, filter hours, air level and raw air/light signals come from `A210`. Filter rating comes separately from `A240`. Do not call the raw signals lux or particulate concentration. A missing rating after a server restart is not zero. Use the complete returned state. See [wire format](protocol.md#device-message-categories--attribute-keys).

## How the working route was found

1. [Existing Winix clients](research.md#prior-art--fallback-reference) controlled the vendor account; the known ESPHome project required opening the appliance. The unit was an outbound Wi-Fi client in normal use. Its temporary setup Wi-Fi was a different interface.
2. Analysis of the Android setup flow identified **separate registration and messaging addresses**. The [GEN2 exchange](protocol.md#message-sequence) lets a setup client supply both. The air purifier remembered a selected message server, but rejected our private certificate. Neither port 1883 nor an alternate CA file address removed the TLS requirement. Those tests did not establish exclusive certificate pinning.
3. Both vendor-published CA files matched Amazon Root CA 1. The owner obtained a matching-name Amazon RSA certificate for a name they control. The tablet and gateway verified the live server first; actual C545 TLS, subscription, telemetry and commands were separate tests. See [certificate evidence](research.md#what-the-certificate-evidence-means).
4. Direct setup alone joined Wi-Fi but did not reach this server. **The successful attempt followed signed-in Winix Smart setup with Openix setup.** The exact account timing was not captured. A proposed router pause ended before success and matched no packets. It is not a setup step. No vendor domain override, copied app login or custom firmware was needed for that result.
5. [Experiments 7–8](research.md#live-custom-pairing-experiments-2026-12-14) proved panel changes and all 11 distinct controls with the unit's direct internet blocked, then repeated the controls after an unplug. Full state arrived within four seconds of the first TCP connection in experiment 7, not necessarily within four seconds of power-on. The owner observed turbo return to low. Other command confirmations were device reports, not independent measurements of the motor or ionizer. This is one successful setup, not yet a repeatability study.

## Recover a listener or rotate the certificate

**Do not order a certificate to fix a disconnected purifier.** First check the service, address mapping, local DNS, clock and existing files. In Cody use `o2ctl services status openix-lan` and `o2ctl services logs openix-lan --lines 12`. Outside Cody use the service manager on that host. Keep identifiers and private material out of shared diagnostics.

1. Identify the current order from the service launch configuration under `~/.local/share/openix/openix.example.com/<ACME-directory-id>/order-…`. The directory ID is the component before `/directory` in the AWS endpoint URI, **not** the endpoint ARN. Do not select an order by modification time: an interrupted order may only have a key. Set `ORDER_DIR` to the chosen absolute directory in a private shell. Use the same user, with private directories mode 0700 and private keys mode 0600.

   For the initial installation only, this selects the first approved order **without opening any key files**. Run in Bash. After rotation use the newly recorded order instead. If this does not identify exactly one directory, stop.

   ```bash
   orders=("$HOME"/.local/share/openix/openix.example.com/*/order-<id>)
   if (( ${#orders[@]} == 1 )) && [[ -d "${orders[0]}" ]]; then
     ORDER_DIR=${orders[0]}
     printf 'Selected %s\\n' "${ORDER_DIR##*/}"
   else
     unset ORDER_DIR
     printf 'Stop: first order missing or ambiguous\\n' >&2
   fi
   ```

2. From the repo root, inspect public dates and do an offline handshake without printing the key:

   ```sh
   openssl x509 -in "$ORDER_DIR/fullchain.pem" -noout -issuer -dates
   python3 tools/check_broker_tls.py openix.example.com "$ORDER_DIR/fullchain.pem" "$ORDER_DIR/server.key"
   ```

   The checker enables two TLS 1.2 suites and reports **one negotiated suite**. Earlier individual suite checks were separate experiments. Success checks hostname, key/chain compatibility, key encipherment and Amazon Root CA 1, not the actual purifier. First certificate expiry: **2027-01-28 13:01:45 EST**. Plan replacement well before that date.

   If the host has lost the supervisor registration and the existing listener is confirmed stopped, the [launch command](../README.md#start-the-isolated-listener) works from this repo with the checked `ORDER_DIR`. Reinstall the pinned dependencies only if missing. Start under supervision with a stable working directory, then verify as below. Restoring the server at the same address with a valid matching certificate does not call for writing new pairing settings.
3. Only for an approved new order: follow [AWS enrollment](../README.md#request-a-test-certificate-optional-online). In Ohio (`us-east-2`) the ACM public ACME endpoint `openix` uses RSA 2048, exact name only, DNS validation. Keep the public validation CNAME. The endpoint's external account binding associates an ACME account with AWS; its one-day expiration did not set the lifetime of the account or server certificate. The owner enters any requested binding values privately, not in chat. Reuse the registered local account. Keep the old valid pair and verify the new directory before switching. This is a **manual rotation plan**, not a tested renewal service.
4. For an unchanged order and an existing registered Cody service, restart only that service when approved. For a new order, change the launch argument to that order; a plain restart with the old path does not rotate it. For a fresh host use the [listener instructions](../README.md#start-the-isolated-listener). Never run two listeners in the same account. Verify `C545 subscribed`, `C545 ready`, then fresh state and a reversible change. If the new chain fails, revert the launch argument to the last still-valid order and restart. Never downgrade TLS or use a public listener to diagnose it.

## If setup is genuinely lost

Only re-pair after explicit approval and with the owner present. Confirm the exact unit, bring up the isolated listener first and have a working 2.4 GHz network and [Winix Smart recovery instructions](https://www.winixamerica.com/winix-smart-app/) ready. The Wi-Fi setup can replace working settings. Do not remove the device from the account, factory reset it, or touch a second unit to diagnose the first.

- Follow the [observed two-stage sequence](research.md#closed-case-test-plan), not a fixed countdown. The second step ran the standalone Python file on a tablet joined to the purifier’s setup Wi-Fi, **not** the stationary server. The temporary tablet wrapper was removed. From the directory containing a trusted copy of [softap_provision.py](../tools/softap_provision.py), the equivalent command for this US unit is:

  ```sh
  python3 -B -W error::getpass.GetPassWarning softap_provision.py --mac "$PURIFIER_MAC" --ssid "$HOME_SSID" --mqtt-host openix.example.com --mqtt-port 8883
  ```

  Set the two variables first. Enter the Wi-Fi password only in the hidden prompt. Keep the terminal private: the setup utility lists nearby networks. Do not copy raw output to tickets. `--scan-only` skips endpoint and Wi-Fi writes; omitting the SSID alone does **not** skip the endpoint write. This tool does not perform account registration.
- Rejoin home Wi-Fi. Confirm, in order: acceptance → correct DHCP client → local service connection → TLS → control subscription → `A100` → fresh `A210` → matching state after a command. Stop at the first missing stage. Repeated vendor HTTPS traffic without a local TCP connection is **not** a TLS rejection at Openix. A dark Wi-Fi light in Sleep is inconclusive. Don't change certificates to solve registration.
- For a repeat offline proof, obtain approval, record original state, keep local DNS and clock available, temporarily isolate just the test unit and broker from the internet with automatic cleanup. Check panel → report and command → physical response + report, then reconnect and safely cold-start. Restore settings and remove temporary rules. This did not test a home-wide outage or expired certificate.
- **Return to stock:** repeat ordinary Winix Smart setup without Openix and verify live app status and one safe control. Only then retire the isolated listener, linked local network service record and LAN DNS if unused. Review certificate retirement separately with the owner. Unplugging alone retained the local destination. The entire rollback after successful local operation has not been rehearsed.

## Public onboarding: design, not implemented

See [docs/public-integration-and-firmware.md](public-integration-and-firmware.md) for the full public Home Assistant onboarding architecture, AWS-free certificate tiers, single-pass registration paths (local HTTPS `/auth` and `registerPairing` API), mTLS/port-conflict design, and custom firmware feasibility assessment.

**Keep stock firmware.** The mobile app requests an update from a [vendor service](research.md#dart-aot-protocol-analysis-comwinixsmartiot). `WFM60-SFP201` uses a proprietary I&C Technology Wi-Fi SoC with no public SDK, no open-source firmware support, no verified local OTA mechanism, and no closed-case recovery. An MQTT control subscription proves none of them. The [ESPHome example](https://github.com/mill1000/esphome-winix-c545) adds wired hardware (`115200`-baud 5 V UART bridge on Display PBA Rev 1.0); it does not reflash this Wi-Fi module over the air. Do not send guessed update commands.

**Verified spare-unit onboarding findings (Experiments 9–12, `aa:bb:cc:44:55:66`, `wifi_ver: 7596`):**
- **100% Winix-cloud-free single-pass setup works:** local HTTPS `/auth` (`uri02`) with our Amazon server cert served Request #1 + Request #2 (`deviceCert` + PKCS#1 `privateKey` signed by our own local 25-year CA) with **zero Winix calls, zero Winix Smart app, and zero Winix account**.
- **Strict local mTLS + custom port `8884` work:** the spare unit connected to `:8884`, passed strict mTLS (`authorized=true`, ~14.5 s client RSA signing -> use `handshakeTimeout >= 30 s`), and published full `A100`–`A240` telemetry.
- **Let's Encrypt rejected:** exact-name Let's Encrypt `classic` RSA-2048 failed 2/2 times with `TLSV1_ALERT_UNKNOWN_CA`. **Amazon Root CA 1 is strictly required** on stock firmware (automate via ~30-day renewal inside HA + managed CSR relay / 1-click AWS template).
- Remaining pre-release checks on the spare unit (never the bedroom unit): test non-443 HTTPS port for `uri02` (e.g., `:8885`), rehearse stock rollback, and verify live certificate auto-renewal hot-reload.

**Proposed public flow summary:**

1. A local Home Assistant integration wizard runs preflight checks (address stability, dedicated non-8883 port, compatible certificate, expiry, local DNS / DNS rebinding check, and clock). Never ship a shared wildcard private key; keep private keys per installation.
2. **Certificate tiers:** test Let's Encrypt `classic` RSA-2048 first; if Amazon Root CA 1 is strictly required, offer a managed stateless CSR relay (zero AWS account, local private keys), one-click BYO-AWS CloudFormation + automatic renewal, and BYO compatible certificate.
3. **Single-pass onboarding:** pursue local HTTPS `/auth` first (100% Winix-cloud-free), falling back to direct `registerPairing` API automation (no Winix Smart app or double pairing), delivered via a guided laptop/host helper (`uvx`) and later a tiny Android/iOS QR companion app.
4. **Multi-unit HA listener:** run an in-process Python TLS 1.2 MQTT listener on a dedicated port, replacing the single-IP allowlist with mTLS client-certificate pinning if the purifier presents a client cert.

Release only after an unfamiliar owner can complete setup and rollback from instructions alone, and after testing an interrupted setup, wrong unit, network outage, time recovery, certificate replacement and host restart. Keep the working bedroom unit as the reference, not the experiment.
