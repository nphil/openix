"""Fan platform for Openix local Winix C545 air purifiers."""

from __future__ import annotations

from typing import Any

from homeassistant.components.fan import FanEntity, FanEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util.percentage import (
    ordered_list_item_to_percentage,
    percentage_to_ordered_list_item,
)

from .const import (
    FAN_SLEEP,
    MODE_AUTO,
    MODE_MANUAL,
    ORDERED_NAMED_FAN_SPEEDS,
    PRESET_AUTO,
    PRESET_MANUAL,
    PRESET_MODES,
    PRESET_SLEEP,
)
from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix fan entities."""
    register_platform_devices(
        hass,
        entry,
        async_add_entities,
        lambda hub, device_id: [OpenixPurifierFan(hub, device_id)],
    )


class OpenixPurifierFan(OpenixEntity, FanEntity):
    """Primary fan entity for a Winix C545 air purifier."""

    _attr_name = None
    _attr_translation_key = "purifier"
    _attr_supported_features = (
        FanEntityFeature.TURN_ON
        | FanEntityFeature.TURN_OFF
        | FanEntityFeature.SET_SPEED
        | FanEntityFeature.PRESET_MODE
    )
    _attr_speed_count = len(ORDERED_NAMED_FAN_SPEEDS)
    _attr_preset_modes = PRESET_MODES

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "fan")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.power

    @property
    def percentage(self) -> int | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        if not dev.state.power:
            return 0
        speed = dev.state.fan_speed
        if speed == FAN_SLEEP:
            return 10
        if speed in ORDERED_NAMED_FAN_SPEEDS:
            return ordered_list_item_to_percentage(ORDERED_NAMED_FAN_SPEEDS, speed)
        return None

    @property
    def preset_mode(self) -> str | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status or not dev.state.power:
            return None
        if dev.state.fan_speed == FAN_SLEEP:
            return PRESET_SLEEP
        if dev.state.mode == MODE_AUTO:
            return PRESET_AUTO
        return PRESET_MANUAL

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return {}
        return {
            "fan_speed": dev.state.fan_speed,
            "operating_mode": dev.state.mode,
            "air_quality": dev.state.air_quality,
            "plasmawave": dev.state.plasmawave,
            "filter_life_percent": dev.state.filter_life_percent,
            "last_command_latency_ms": dev.state.last_command_latency_ms,
        }

    async def async_turn_on(
        self,
        percentage: int | None = None,
        preset_mode: str | None = None,
        **kwargs: Any,
    ) -> None:
        if preset_mode is not None:
            await self.async_set_preset_mode(preset_mode)
            return
        if percentage is not None:
            await self.async_set_percentage(percentage)
            return
        await self.hub.async_set_power(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_power(self.device_id, False)

    async def async_set_percentage(self, percentage: int) -> None:
        if percentage <= 0:
            await self.hub.async_set_power(self.device_id, False)
            return
        named_speed = percentage_to_ordered_list_item(ORDERED_NAMED_FAN_SPEEDS, percentage)
        await self.hub.async_set_fan_speed(self.device_id, named_speed)

    async def async_set_preset_mode(self, preset_mode: str) -> None:
        mode = preset_mode.lower()
        dev = self.hub.devices.get(self.device_id)
        if dev and not dev.state.power:
            await self.hub.async_set_power(self.device_id, True)
        if mode == PRESET_SLEEP:
            await self.hub.async_set_fan_speed(self.device_id, FAN_SLEEP)
        elif mode == PRESET_AUTO:
            await self.hub.async_set_mode(self.device_id, MODE_AUTO)
        elif mode == PRESET_MANUAL:
            await self.hub.async_set_mode(self.device_id, MODE_MANUAL)
        else:
            raise ValueError(f"Unsupported preset mode: {preset_mode!r}")
