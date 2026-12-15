"""Binary sensor platform for Openix local Winix C545 air purifiers."""

from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub
from .runtime import OpenixConfigEntry

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: OpenixConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix binary sensor entities."""
    register_platform_devices(
        hass,
        entry,
        async_add_entities,
        lambda hub, device_id: [
            OpenixConnectedBinarySensor(hub, device_id),
            OpenixFilterReplaceBinarySensor(hub, device_id),
        ],
    )


class OpenixConnectedBinarySensor(OpenixEntity, BinarySensorEntity):
    """Local mTLS connection state (always available so disconnects are visible)."""

    _attr_translation_key = "connected"
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "connected")

    @property
    def available(self) -> bool:
        return self.device_id in self.hub.devices

    @property
    def is_on(self) -> bool:
        dev = self.hub.devices.get(self.device_id)
        return bool(dev and dev.connected)


class OpenixFilterReplaceBinarySensor(OpenixEntity, BinarySensorEntity):
    """Alert when operating hours meet or exceed the rated HEPA filter lifetime."""

    _attr_translation_key = "filter_replacement"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "filter_replacement")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.filter_needs_replacement
