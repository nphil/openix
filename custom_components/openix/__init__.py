"""The Openix local Winix C545 air purifier integration."""

from __future__ import annotations

import logging
from pathlib import Path

import voluptuous as vol

from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    EVENT_HOMEASSISTANT_STARTED,
    EVENT_HOMEASSISTANT_STOP,
    Platform,
)
from homeassistant.core import CoreState, Event, HomeAssistant, ServiceCall
from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers import (
    config_validation as cv,
    device_registry as dr,
    entity_registry as er,
)
from homeassistant.helpers.typing import ConfigType
from homeassistant.loader import async_get_integration

from .const import (
    CARD_ASSET_BASE,
    CARD_URL,
    CONF_AUTH_PORT,
    CONF_MQTT_PORT,
    DEFAULT_AUTH_PORT,
    DEFAULT_MQTT_HOST,
    DEFAULT_MQTT_PORT,
    DEFAULT_PAIRING_TIMEOUT_S,
    DOMAIN,
)
from .hub import OpenixHub
from .provisioning import (
    OpenixPairPageView,
    OpenixPairPs1View,
    OpenixPairScriptView,
    OpenixPairStatusView,
)

_LOGGER = logging.getLogger(__name__)
_STATIC_PATH_KEY = f"{DOMAIN}_static_path_registered"
_VIEWS_KEY = f"{DOMAIN}_views_registered"
_SERVICES_KEY = f"{DOMAIN}_services_registered"

PLATFORMS: list[Platform] = [
    Platform.FAN,
    Platform.SWITCH,
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up Openix HTTP views and services."""
    if not hass.data.get(_VIEWS_KEY):
        hass.data[_VIEWS_KEY] = True
        hass.http.register_view(OpenixPairPageView())
        hass.http.register_view(OpenixPairStatusView())
        hass.http.register_view(OpenixPairScriptView())
        hass.http.register_view(OpenixPairPs1View())
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Openix hub from a config entry."""
    cfg = {**entry.data, **entry.options}
    hub = OpenixHub(
        hass,
        mqtt_host=DEFAULT_MQTT_HOST,
        mqtt_port=int(cfg.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT)),
        auth_port=int(cfg.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT)),
    )
    try:
        await hub.async_start()
    except Exception as err:  # noqa: BLE001
        await hub.async_stop()
        raise ConfigEntryNotReady(
            f"Cannot start Openix hub on TLS port {hub.mqtt_port}: {err}"
        ) from err

    try:
        entry.runtime_data = hub

        # Seed previously paired purifiers so entities exist immediately on HA restart
        dev_reg = dr.async_get(hass)
        for dev_entry in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
            mac = ""
            for conn_type, conn_val in dev_entry.connections:
                if conn_type == dr.CONNECTION_NETWORK_MAC:
                    mac = str(conn_val).upper()
                    break
            for domain, ident in dev_entry.identifiers:
                if domain == DOMAIN:
                    hub.seed_device(ident, mac_hint=mac)

        async def _on_stop(_event: Event) -> None:
            await hub.async_stop()

        entry.async_on_unload(
            hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _on_stop)
        )
        entry.async_on_unload(entry.add_update_listener(_async_reload_entry))

        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
        await _async_register_card(hass)
        _register_services(hass)
    except Exception:
        await hub.async_stop()
        raise
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload an Openix config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        await entry.runtime_data.async_stop()
    return unload_ok


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: ConfigEntry, device_entry: dr.DeviceEntry
) -> bool:
    """Allow deleting a purifier from the UI once it is no longer connected.

    A purifier that is still plugged in and paired would simply reconnect and reappear,
    so removal is refused while its mTLS session is up.
    """
    hub: OpenixHub = entry.runtime_data
    device_id = next(
        (ident for domain, ident in device_entry.identifiers if domain == DOMAIN), None
    )
    return device_id is None or await hub.async_forget_device(device_id)


async def _async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


def _register_services(hass: HomeAssistant) -> None:
    if hass.data.get(_SERVICES_KEY):
        return
    hass.data[_SERVICES_KEY] = True

    def _active_hub() -> OpenixHub:
        hub: OpenixHub | None = hass.data.get(DOMAIN, {}).get("active_hub")
        if hub is None:
            raise HomeAssistantError("Openix hub is not running")
        return hub

    async def _svc_start_pairing(call: ServiceCall) -> None:
        timeout_s = int(call.data.get("duration", DEFAULT_PAIRING_TIMEOUT_S))
        await _active_hub().async_start_pairing(timeout_s=timeout_s)

    async def _svc_stop_pairing(_call: ServiceCall) -> None:
        hub: OpenixHub | None = hass.data.get(DOMAIN, {}).get("active_hub")
        if hub is not None:
            await hub.async_stop_pairing()

    async def _svc_renew_certificate(call: ServiceCall) -> None:
        await _active_hub().async_renew_certificate(
            force=bool(call.data.get("force", True))
        )

    async def _svc_send_attribute(call: ServiceCall) -> None:
        hub = _active_hub()
        entity_id = str(call.data["entity_id"])
        attr = str(call.data["attribute"]).strip()
        val = str(call.data["value"]).strip()

        ent = er.async_get(hass).async_get(entity_id)
        dev_entry = dr.async_get(hass).async_get(ent.device_id) if ent and ent.device_id else None
        device_id = next(
            (ident for dom, ident in dev_entry.identifiers if dom == DOMAIN), None
        ) if dev_entry else None
        if not device_id:
            raise HomeAssistantError(f"{entity_id} is not an Openix purifier")
        try:
            confirmed = await hub.mqtt_server.async_send_command(device_id, attr, val)
        except ConnectionError as err:
            raise HomeAssistantError("The purifier is offline") from err
        _LOGGER.info(
            "Openix send_attribute %s -> %s=%s (confirmed=%s)",
            device_id,
            attr,
            val,
            confirmed,
        )

    hass.services.async_register(
        DOMAIN,
        "start_pairing",
        _svc_start_pairing,
        schema=vol.Schema(
            {
                vol.Optional("duration", default=DEFAULT_PAIRING_TIMEOUT_S): vol.All(
                    vol.Coerce(int), vol.Range(min=60, max=1800)
                )
            }
        ),
    )
    hass.services.async_register(DOMAIN, "stop_pairing", _svc_stop_pairing)
    hass.services.async_register(
        DOMAIN,
        "renew_certificate",
        _svc_renew_certificate,
        schema=vol.Schema({vol.Optional("force", default=True): bool}),
    )
    hass.services.async_register(
        DOMAIN,
        "send_attribute",
        _svc_send_attribute,
        schema=vol.Schema(
            {
                vol.Required("entity_id"): cv.entity_id,
                vol.Required("attribute"): str,
                vol.Required("value"): str,
            }
        ),
    )


async def _async_register_card(hass: HomeAssistant) -> None:
    """Serve the bundled Openix Lovelace card and register it as a storage resource."""
    if not hass.data.get(_STATIC_PATH_KEY):
        hass.data[_STATIC_PATH_KEY] = True
        await hass.http.async_register_static_paths(
            [
                StaticPathConfig(
                    CARD_ASSET_BASE,
                    str(Path(__file__).parent / "www"),
                    cache_headers=False,
                )
            ]
        )

    if hass.state is CoreState.running:
        await _async_add_resource(hass)
    else:

        async def _on_started(_event: Event) -> None:
            await _async_add_resource(hass)

        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _on_started)


async def _async_add_resource(hass: HomeAssistant) -> None:
    """Create or update the Lovelace resource entry for openix-card.js."""
    lovelace = hass.data.get("lovelace")
    resources = getattr(lovelace, "resources", None)
    mode = getattr(lovelace, "resource_mode", None) or getattr(lovelace, "mode", None)
    if resources is None or mode != "storage":
        _LOGGER.info(
            "Lovelace not in storage mode (mode=%s); add %s manually",
            mode,
            CARD_URL,
        )
        return

    try:
        # Home Assistant only loads the storage collection when a dashboard first asks for
        # it; asking here loads it on demand instead of waiting for a browser to connect.
        await resources.async_get_info()
        integration = await async_get_integration(hass, DOMAIN)
        url = f"{CARD_URL}?v={integration.version}"
        existing = next(
            (
                item
                for item in resources.async_items()
                if item.get("url", "").split("?")[0] == CARD_URL
            ),
            None,
        )
        if existing is None:
            await resources.async_create_item({"res_type": "module", "url": url})
            _LOGGER.info("Registered Openix card resource %s", url)
        elif existing["url"] != url:
            await resources.async_update_item(existing["id"], {"url": url})
            _LOGGER.info("Updated Openix card resource to %s", url)
    except Exception:  # noqa: BLE001
        _LOGGER.exception("Could not register Openix card resource")
