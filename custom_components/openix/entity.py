"""Shared base entity and dynamic device registration for Openix purifiers."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import (
    DOMAIN,
    SIGNAL_DEVICE_NEW,
    SIGNAL_DEVICE_REMOVED,
    SIGNAL_DEVICE_UPDATE,
)
from .hub import OpenixHub
from .mqtt_server import OpenixDevice
from .runtime import OpenixConfigEntry


class OpenixEntity(Entity):
    """Shared base entity subscribed to local mTLS push updates for one C545."""

    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(self, hub: OpenixHub, device_id: str, key: str) -> None:
        self.hub = hub
        self.device_id = device_id
        self._attr_unique_id = f"{device_id}_{key}"

    @property
    def device(self) -> OpenixDevice:
        return self.hub.devices[self.device_id]

    @property
    def available(self) -> bool:
        """Available while connected, and through the short reconnect grace period."""
        dev = self.hub.devices.get(self.device_id)
        return bool(dev and dev.reachable)

    @property
    def device_info(self) -> DeviceInfo:
        dev = self.hub.devices.get(self.device_id)
        short = dev.short_id if dev else self.device_id[-4:].upper()
        connections = (
            {(CONNECTION_NETWORK_MAC, dev.mac_hint.lower())}
            if dev and dev.mac_hint
            else set()
        )
        model = dev.model_id if dev and dev.model_id else "C545"
        return DeviceInfo(
            identifiers={(DOMAIN, self.device_id)},
            connections=connections,
            manufacturer="Winix",
            model=model,
            name=f"Winix {model} {short}",
            sw_version=dev.sw_version if dev else None,
        )

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass,
                f"{SIGNAL_DEVICE_UPDATE}_{self.device_id}",
                self._handle_update,
            )
        )

    @callback
    def _handle_update(self) -> None:
        self.async_write_ha_state()


def register_platform_devices(
    hass: HomeAssistant,
    entry: OpenixConfigEntry,
    async_add_entities: AddEntitiesCallback,
    factory: Callable[[OpenixHub, str], Sequence[Entity]],
) -> None:
    """Register entities for existing and future connected purifiers."""
    hub = entry.runtime_data
    added: set[str] = set()

    @callback
    def _add_for_device(device_id: str) -> None:
        if device_id in added:
            return
        added.add(device_id)
        async_add_entities(factory(hub, device_id))

    for device_id in list(hub.devices):
        _add_for_device(device_id)

    @callback
    def _forget_device(device_id: str) -> None:
        added.discard(device_id)

    entry.async_on_unload(
        async_dispatcher_connect(hass, SIGNAL_DEVICE_NEW, _add_for_device)
    )
    entry.async_on_unload(
        async_dispatcher_connect(hass, SIGNAL_DEVICE_REMOVED, _forget_device)
    )
