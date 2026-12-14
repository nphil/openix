"""Guided Config Flow & Pairing Wizard for Openix."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from homeassistant.helpers.storage import Store

from .acme import CertProvisionError
from .certs import OpenixCertStore, STORAGE_KEY, STORAGE_VERSION
from .const import (
    CERT_MODE_AWS_ACME,
    CERT_MODE_MANUAL,
    CERT_MODE_RELAY,
    CONF_ACME_DIRECTORY,
    CONF_ACME_EAB_HMAC,
    CONF_ACME_EAB_KID,
    CONF_AUTH_PORT,
    CONF_BROKER_HOST,
    CONF_CERT_MODE,
    CONF_MANUAL_CERT_PEM,
    CONF_MANUAL_KEY_PEM,
    CONF_MQTT_PORT,
    CONF_RELAY_URL,
    DEFAULT_AUTH_PORT,
    DEFAULT_MQTT_PORT,
    DEFAULT_RELAY_URL,
    DOMAIN,
    PAIR_PAGE_PATH,
    PAIR_PS1_PATH,
    PAIR_SCRIPT_PATH,
)
from .hub import (
    OpenixHub,
    async_check_dns,
    check_port_available,
    detect_local_ipv4,
    pick_free_port,
)

_LOGGER = logging.getLogger(__name__)


def _mode_selector() -> SelectSelector:
    return SelectSelector(
        SelectSelectorConfig(
            options=[
                SelectOptionDict(
                    value=CERT_MODE_RELAY,
                    label="Quick Setup — Zero AWS / Zero Domain (ox.15ch.uk relay)",
                ),
                SelectOptionDict(
                    value=CERT_MODE_AWS_ACME,
                    label="Your Own Domain — Automatic AWS ACM Public ACME",
                ),
                SelectOptionDict(
                    value=CERT_MODE_MANUAL,
                    label="Your Own Domain — Bring Your Own Amazon Root CA 1 Certificate",
                ),
            ],
            mode=SelectSelectorMode.LIST,
        )
    )


def _format_cert_error(err: CertProvisionError) -> tuple[str, str]:
    """Return (translation error key, plain-language detail)."""
    known = {
        "relay_unreachable",
        "relay_error",
        "relay_rate_limited",
        "acme_unreachable",
        "acme_auth_failed",
        "acme_domain_pending",
        "acme_order_failed",
        "acme_timeout",
        "invalid_cert_pem",
        "invalid_key_pem",
        "cert_not_rsa2048",
        "key_mismatch",
        "cert_no_key_encipherment",
        "cert_hostname_mismatch",
        "cert_not_amazon_root",
        "cert_expired",
    }
    key = err.error_code if err.error_code in known else "cert_error"
    return key, str(err)


async def _get_cert_store(hass: HomeAssistant) -> OpenixCertStore:
    hub: OpenixHub | None = hass.data.get(DOMAIN, {}).get("active_hub")
    if hub is not None:
        return hub.cert_store
    store = OpenixCertStore(Store(hass, STORAGE_VERSION, STORAGE_KEY))
    await store.async_load()
    return store


def _validate_ports(
    mqtt_port: int,
    auth_port: int,
    *,
    active_mqtt_port: int | None = None,
    active_auth_port: int | None = None,
) -> tuple[str | None, str]:
    """Verify requested ports are distinct and bindable on this Home Assistant host."""
    if mqtt_port == auth_port:
        return (
            "ports_identical",
            f"MQTT port ({mqtt_port}) and pairing port ({auth_port}) must be different.",
        )
    if mqtt_port != active_mqtt_port:
        ok, err = check_port_available(mqtt_port)
        if not ok:
            suggested = pick_free_port(max(DEFAULT_MQTT_PORT, mqtt_port + 1))
            return (
                "mqtt_port_busy",
                f"Port {mqtt_port} is already in use on Home Assistant ({err}). "
                f"Try free port {suggested}.",
            )
    if auth_port != active_auth_port:
        ok, err = check_port_available(auth_port)
        if not ok:
            return (
                "auth_port_busy",
                f"Pairing port {auth_port} is already in use on Home Assistant ({err}).",
            )
    return None, ""


class OpenixConfigFlow(ConfigFlow, domain=DOMAIN):
    """Guided initial setup wizard for the Openix local hub."""

    VERSION = 1

    def __init__(self) -> None:
        self._cert_mode: str = CERT_MODE_RELAY
        self._broker_host: str = ""
        self._mqtt_port: int = pick_free_port(DEFAULT_MQTT_PORT)
        self._auth_port: int = DEFAULT_AUTH_PORT
        self._relay_url: str = DEFAULT_RELAY_URL
        self._acme_directory: str = ""
        self._last_error_detail: str = ""

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 1: Choose how to obtain the Amazon Root CA 1 broker certificate."""
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()

        if user_input is not None:
            self._cert_mode = str(user_input[CONF_CERT_MODE])
            if self._cert_mode == CERT_MODE_RELAY:
                return await self.async_step_relay()
            if self._cert_mode == CERT_MODE_AWS_ACME:
                return await self.async_step_aws_acme()
            return await self.async_step_manual()

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {vol.Required(CONF_CERT_MODE, default=CERT_MODE_RELAY): _mode_selector()}
            ),
        )

    async def async_step_relay(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2a: Zero-AWS Quick Setup via stateless certificate relay."""
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            self._relay_url = str(user_input.get(CONF_RELAY_URL, DEFAULT_RELAY_URL)).strip().rstrip("/")
            self._mqtt_port = int(user_input.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
            self._auth_port = int(user_input.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            port_err, port_detail = _validate_ports(self._mqtt_port, self._auth_port)
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            else:
                try:
                    store = await _get_cert_store(self.hass)
                    session = async_get_clientsession(self.hass)
                    result = await store.async_provision_relay(session, self._relay_url)
                    self._broker_host = result.hostname
                    return await self.async_step_dns_check()
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                    _LOGGER.warning("Openix Quick Setup relay failed: %s", err)
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
                    _LOGGER.exception("Unexpected error during Openix relay setup")

        return self.async_show_form(
            step_id="relay",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_RELAY_URL, default=self._relay_url): str,
                    vol.Required(CONF_MQTT_PORT, default=self._mqtt_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Required(CONF_AUTH_PORT, default=self._auth_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_aws_acme(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2b: Use Your Own Domain with Automatic AWS ACM Public ACME."""
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            host = str(user_input[CONF_BROKER_HOST]).strip().lower()
            directory = str(user_input[CONF_ACME_DIRECTORY]).strip()
            eab_kid = str(user_input.get(CONF_ACME_EAB_KID, "")).strip() or None
            eab_hmac = str(user_input.get(CONF_ACME_EAB_HMAC, "")).strip() or None
            self._mqtt_port = int(user_input.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
            self._auth_port = int(user_input.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            self._broker_host = host
            self._acme_directory = directory

            port_err, port_detail = _validate_ports(self._mqtt_port, self._auth_port)
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            else:
                try:
                    store = await _get_cert_store(self.hass)
                    session = async_get_clientsession(self.hass)
                    result = await store.async_provision_aws_acme(
                        session, host, directory, eab_kid=eab_kid, eab_hmac=eab_hmac
                    )
                    self._broker_host = result.hostname
                    return await self.async_step_dns_check()
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                    _LOGGER.warning("Openix AWS ACME setup failed for %s: %s", host, err)
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
                    _LOGGER.exception("Unexpected error during Openix AWS ACME setup")

        return self.async_show_form(
            step_id="aws_acme",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_BROKER_HOST, default=self._broker_host): str,
                    vol.Required(CONF_ACME_DIRECTORY, default=self._acme_directory): str,
                    vol.Optional(CONF_ACME_EAB_KID, default=""): str,
                    vol.Optional(CONF_ACME_EAB_HMAC, default=""): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    ),
                    vol.Required(CONF_MQTT_PORT, default=self._mqtt_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Required(CONF_AUTH_PORT, default=self._auth_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_manual(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2c: Use Your Own Domain with a manually provided Amazon Root CA 1 cert."""
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            host = str(user_input[CONF_BROKER_HOST]).strip().lower()
            cert_pem = str(user_input[CONF_MANUAL_CERT_PEM]).strip()
            key_pem = str(user_input[CONF_MANUAL_KEY_PEM]).strip()
            self._mqtt_port = int(user_input.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
            self._auth_port = int(user_input.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            self._broker_host = host

            port_err, port_detail = _validate_ports(self._mqtt_port, self._auth_port)
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            else:
                try:
                    store = await _get_cert_store(self.hass)
                    await store.async_install_manual_cert(host, cert_pem, key_pem)
                    return await self.async_step_dns_check()
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                    _LOGGER.warning("Openix manual certificate check failed for %s: %s", host, err)
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
                    _LOGGER.exception("Unexpected error during Openix manual cert setup")

        return self.async_show_form(
            step_id="manual",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_BROKER_HOST, default=self._broker_host): str,
                    vol.Required(CONF_MANUAL_CERT_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                    vol.Required(CONF_MANUAL_KEY_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                    vol.Required(CONF_MQTT_PORT, default=self._mqtt_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Required(CONF_AUTH_PORT, default=self._auth_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_dns_check(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 3: Verify local router DNS points the broker hostname to Home Assistant.

        Avoids querying DNS on the initial render so hassio_dns does not cache a negative
        NXDOMAIN before the user has had a chance to add the router record.
        """
        ha_ip = detect_local_ipv4()
        errors: dict[str, str] = {}
        dns_status = (
            "Add the record above in your router first, then tap Submit to verify it live."
        )

        if user_input is not None:
            skip_dns = bool(user_input.get("skip_dns_check", False))
            dns = await async_check_dns(self._broker_host, expected_ip=ha_ip)
            if dns.matches_ha or skip_dns:
                return self.async_create_entry(
                    title=f"Openix ({self._broker_host})",
                    data={
                        CONF_CERT_MODE: self._cert_mode,
                        CONF_BROKER_HOST: self._broker_host,
                        CONF_RELAY_URL: self._relay_url,
                        CONF_ACME_DIRECTORY: self._acme_directory,
                    },
                    options={
                        CONF_MQTT_PORT: self._mqtt_port,
                        CONF_AUTH_PORT: self._auth_port,
                    },
                )
            errors["base"] = "dns_mismatch"
            if dns.resolved_ips:
                dns_status = (
                    f"Checked via {dns.resolver_used}: resolved to {', '.join(dns.resolved_ips)} "
                    f"(expected Home Assistant IP {ha_ip})"
                )
            else:
                dns_status = f"Checked via {dns.resolver_used}: {dns.error or 'no record yet'}"

        return self.async_show_form(
            step_id="dns_check",
            data_schema=vol.Schema(
                {
                    vol.Optional("skip_dns_check", default=False): bool,
                }
            ),
            errors=errors,
            description_placeholders={
                "broker_host": self._broker_host,
                "ha_ip": ha_ip,
                "dns_status": dns_status,
            },
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return OpenixOptionsFlow()


class OpenixOptionsFlow(OptionsFlow):
    """Guided Purifier Pairing Wizard, Hub Settings, and Domain/Cert Switcher."""

    def __init__(self) -> None:
        self._pairing_error: str = ""

    def _get_hub(self) -> OpenixHub | None:
        return self.hass.data.get(DOMAIN, {}).get("active_hub")

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Main Openix menu: Pair a purifier, hub settings, or change domain/cert."""
        return self.async_show_menu(
            step_id="init",
            menu_options=["pair_purifier", "hub_settings", "change_cert_mode"],
        )

    async def async_step_pair_purifier(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Guided Purifier Onboarding Wizard with live status & error diagnostics."""
        hub = self._get_hub()
        if hub is None:
            return self.async_abort(reason="hub_not_running")

        errors: dict[str, str] = {}
        error_detail = ""

        if user_input is not None:
            action = str(user_input.get("action", "refresh"))
            if action == "finish":
                await hub.async_stop_pairing()
                return self.async_abort(reason="pairing_complete")
            # "refresh" simply re-renders the live snapshot below

        if not hub.pairing_active:
            try:
                await hub.async_start_pairing()
            except OSError as err:
                errors["base"] = "auth_port_busy"
                error_detail = str(err)

        snap = hub.get_pairing_snapshot()
        ha_ip = detect_local_ipv4()
        ha_port = getattr(self.hass.http, "server_port", 8123) or 8123
        port_part = "" if ha_port == 80 else f":{ha_port}"
        ha_base = f"http://{ha_ip}{port_part}"
        pair_url = f"{ha_base}{PAIR_PAGE_PATH}"
        mac_cmd = f"curl -fsSL {ha_base}{PAIR_SCRIPT_PATH} -o openix_pair.py"
        win_cmd = f"irm {ha_base}{PAIR_PS1_PATH} -OutFile openix_pair.ps1"

        events = snap.get("events", [])[-6:]
        log_lines = (
            "\n".join(f"[{e['time']}] {e['message']}" for e in events)
            if events
            else "Waiting for purifier..."
        )
        paired = snap.get("newly_paired", [])
        connected = snap.get("connected_devices", [])
        status_summary = (
            f"Paired in this session: {', '.join(paired)}"
            if paired
            else f"Listening ({snap.get('remaining_s', 0)}s left). Connected purifiers: {len(connected)}."
        )

        return self.async_show_form(
            step_id="pair_purifier",
            data_schema=vol.Schema(
                {
                    vol.Required("action", default="finish" if paired else "refresh"): SelectSelector(
                        SelectSelectorConfig(
                            options=[
                                SelectOptionDict(
                                    value="refresh",
                                    label="Refresh live pairing status (or pair another purifier)",
                                ),
                                SelectOptionDict(
                                    value="finish",
                                    label="Done — close pairing window",
                                ),
                            ],
                            mode=SelectSelectorMode.LIST,
                        )
                    )
                }
            ),
            errors=errors,
            description_placeholders={
                "pair_url": pair_url,
                "mac_cmd": mac_cmd,
                "win_cmd": win_cmd,
                "broker_host": snap.get("broker_host", ""),
                "status_summary": status_summary,
                "pairing_log": log_lines,
                "error_detail": error_detail or "None",
            },
        )

    async def async_step_hub_settings(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage MQTT/Auth ports, view certificate health, or renew certificate now."""
        hub = self._get_hub()
        errors: dict[str, str] = {}
        detail = ""
        current = {**self.config_entry.data, **self.config_entry.options}

        if user_input is not None:
            new_mqtt = int(user_input[CONF_MQTT_PORT])
            new_auth = int(user_input[CONF_AUTH_PORT])
            renew_now = bool(user_input.get("renew_now", False))
            active_mqtt = hub.mqtt_port if (hub and hub.mqtt_server.is_running) else None
            active_auth = hub.auth_port if (hub and hub.pairing_active) else None
            port_err, port_detail = _validate_ports(
                new_mqtt,
                new_auth,
                active_mqtt_port=active_mqtt,
                active_auth_port=active_auth,
            )
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            elif renew_now and hub is not None:
                try:
                    await hub.async_renew_certificate(force=True)
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
            if not errors:
                old_mqtt = int(current.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
                old_auth = int(current.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
                if new_mqtt == old_mqtt and new_auth == old_auth and hub is not None:
                    return self.async_abort(reason="settings_saved")
                return self.async_create_entry(
                    title="",
                    data={
                        CONF_MQTT_PORT: new_mqtt,
                        CONF_AUTH_PORT: new_auth,
                    },
                )

        cert_summary = "Unavailable"
        if hub is not None:
            st = hub.get_cert_status()
            if st.valid and st.not_after:
                cert_summary = (
                    f"{st.hostname} ({st.mode}) — valid, {st.days_remaining} days remaining "
                    f"(expires {st.not_after.date().isoformat()})"
                )
            else:
                cert_summary = f"{st.hostname or '(none)'} — {st.error or 'invalid'}"

        return self.async_show_form(
            step_id="hub_settings",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_MQTT_PORT,
                        default=int(current.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT)),
                    ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
                    vol.Required(
                        CONF_AUTH_PORT,
                        default=int(current.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT)),
                    ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
                    vol.Optional("renew_now", default=False): bool,
                }
            ),
            errors=errors,
            description_placeholders={
                "cert_summary": cert_summary,
                "error_detail": detail or "None",
            },
        )

    async def async_step_change_cert_mode(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Switch between Quick Setup (ox.15ch.uk), Your Own AWS ACME Domain, or BYO Cert."""
        if user_input is not None:
            mode = str(user_input[CONF_CERT_MODE])
            if mode == CERT_MODE_RELAY:
                return await self.async_step_reconfig_relay()
            if mode == CERT_MODE_AWS_ACME:
                return await self.async_step_reconfig_aws_acme()
            return await self.async_step_reconfig_manual()

        current_mode = str(self.config_entry.data.get(CONF_CERT_MODE, CERT_MODE_RELAY))
        return self.async_show_form(
            step_id="change_cert_mode",
            data_schema=vol.Schema(
                {vol.Required(CONF_CERT_MODE, default=current_mode): _mode_selector()}
            ),
        )

    async def async_step_reconfig_relay(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        detail = ""
        relay_default = str(self.config_entry.data.get(CONF_RELAY_URL, DEFAULT_RELAY_URL))

        if user_input is not None:
            relay_url = str(user_input[CONF_RELAY_URL]).strip().rstrip("/")
            try:
                store = await _get_cert_store(self.hass)
                res = await store.async_provision_relay(
                    async_get_clientsession(self.hass), relay_url
                )
                self.hass.config_entries.async_update_entry(
                    self.config_entry,
                    title=f"Openix ({res.hostname})",
                    data={
                        **self.config_entry.data,
                        CONF_CERT_MODE: CERT_MODE_RELAY,
                        CONF_BROKER_HOST: res.hostname,
                        CONF_RELAY_URL: relay_url,
                    },
                )
                hub = self._get_hub()
                if hub is not None:
                    await hub.mqtt_server.async_reload_tls()
                return self.async_abort(reason="cert_updated")
            except CertProvisionError as err:
                err_key, detail = _format_cert_error(err)
                errors["base"] = err_key
            except Exception as err:  # noqa: BLE001
                errors["base"] = "cert_error"
                detail = str(err)
                _LOGGER.exception("Unexpected error switching Openix to relay mode")

        return self.async_show_form(
            step_id="reconfig_relay",
            data_schema=vol.Schema({vol.Required(CONF_RELAY_URL, default=relay_default): str}),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_reconfig_aws_acme(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        detail = ""
        host_default = str(self.config_entry.data.get(CONF_BROKER_HOST, ""))
        dir_default = str(self.config_entry.data.get(CONF_ACME_DIRECTORY, ""))

        if user_input is not None:
            host = str(user_input[CONF_BROKER_HOST]).strip().lower()
            directory = str(user_input[CONF_ACME_DIRECTORY]).strip()
            eab_kid = str(user_input.get(CONF_ACME_EAB_KID, "")).strip() or None
            eab_hmac = str(user_input.get(CONF_ACME_EAB_HMAC, "")).strip() or None
            try:
                store = await _get_cert_store(self.hass)
                res = await store.async_provision_aws_acme(
                    async_get_clientsession(self.hass),
                    host,
                    directory,
                    eab_kid=eab_kid,
                    eab_hmac=eab_hmac,
                )
                self.hass.config_entries.async_update_entry(
                    self.config_entry,
                    title=f"Openix ({res.hostname})",
                    data={
                        **self.config_entry.data,
                        CONF_CERT_MODE: CERT_MODE_AWS_ACME,
                        CONF_BROKER_HOST: res.hostname,
                        CONF_ACME_DIRECTORY: directory,
                    },
                )
                hub = self._get_hub()
                if hub is not None:
                    await hub.mqtt_server.async_reload_tls()
                return self.async_abort(reason="cert_updated")
            except CertProvisionError as err:
                err_key, detail = _format_cert_error(err)
                errors["base"] = err_key
            except Exception as err:  # noqa: BLE001
                errors["base"] = "cert_error"
                detail = str(err)
                _LOGGER.exception("Unexpected error switching Openix to AWS ACME mode")

        return self.async_show_form(
            step_id="reconfig_aws_acme",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_BROKER_HOST, default=host_default): str,
                    vol.Required(CONF_ACME_DIRECTORY, default=dir_default): str,
                    vol.Optional(CONF_ACME_EAB_KID, default=""): str,
                    vol.Optional(CONF_ACME_EAB_HMAC, default=""): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_reconfig_manual(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        detail = ""
        host_default = str(self.config_entry.data.get(CONF_BROKER_HOST, ""))

        if user_input is not None:
            host = str(user_input[CONF_BROKER_HOST]).strip().lower()
            cert_pem = str(user_input[CONF_MANUAL_CERT_PEM]).strip()
            key_pem = str(user_input[CONF_MANUAL_KEY_PEM]).strip()
            try:
                store = await _get_cert_store(self.hass)
                await store.async_install_manual_cert(host, cert_pem, key_pem)
                self.hass.config_entries.async_update_entry(
                    self.config_entry,
                    title=f"Openix ({host})",
                    data={
                        **self.config_entry.data,
                        CONF_CERT_MODE: CERT_MODE_MANUAL,
                        CONF_BROKER_HOST: host,
                    },
                )
                hub = self._get_hub()
                if hub is not None:
                    await hub.mqtt_server.async_reload_tls()
                return self.async_abort(reason="cert_updated")
            except CertProvisionError as err:
                err_key, detail = _format_cert_error(err)
                errors["base"] = err_key
            except Exception as err:  # noqa: BLE001
                errors["base"] = "cert_error"
                detail = str(err)
                _LOGGER.exception("Unexpected error switching Openix to manual cert mode")

        return self.async_show_form(
            step_id="reconfig_manual",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_BROKER_HOST, default=host_default): str,
                    vol.Required(CONF_MANUAL_CERT_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                    vol.Required(CONF_MANUAL_KEY_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )
