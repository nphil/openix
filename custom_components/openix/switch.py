"""Switch platform for Openix local Winix C545 purifiers."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix switch entities."""
    register_platform_devices(
        hass,
        entry,
        async_add_entities,
        lambda hub, device_id: [
            OpenixPlasmaWaveSwitch(hub, device_id),
            OpenixRestorePowerSwitch(hub, device_id),
        ],
    )


class OpenixPlasmaWaveSwitch(OpenixEntity, SwitchEntity):
    """Toggle for Winix PlasmaWave ionization."""

    _attr_translation_key = "plasmawave"

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "plasmawave")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.plasmawave

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.hub.async_set_plasmawave(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_plasmawave(self.device_id, False)


class OpenixRestorePowerSwitch(OpenixEntity, SwitchEntity):
    """Configuration toggle to automatically resume a purifier after a power outage."""

    _attr_translation_key = "restore_after_power_loss"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "restore_after_power_loss")

    @property
    def available(self) -> bool:
        return self.device_id in self.hub.devices

    @property
    def is_on(self) -> bool:
        dev = self.hub.devices.get(self.device_id)
        return bool(dev and dev.restore_after_power_loss)

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.hub.async_set_restore_after_power_loss(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_restore_after_power_loss(self.device_id, False)
