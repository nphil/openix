"""Sensor platform for Openix local Winix C545 air purifiers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory, PERCENTAGE, UnitOfTime
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub
from .mqtt_server import OpenixDevice


@dataclass(frozen=True, kw_only=True)
class OpenixSensorDescription(SensorEntityDescription):
    """Describe an Openix C545 sensor entity."""

    value_fn: Callable[[OpenixDevice], Any]


SENSOR_DESCRIPTIONS: tuple[OpenixSensorDescription, ...] = (
    OpenixSensorDescription(
        key="air_quality",
        translation_key="air_quality",
        device_class=SensorDeviceClass.ENUM,
        options=["good", "fair", "poor"],
        value_fn=lambda d: d.state.air_quality,
    ),
    OpenixSensorDescription(
        key="filter_life",
        translation_key="filter_life",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.filter_life_percent,
    ),
    OpenixSensorDescription(
        key="air_quality_raw",
        translation_key="air_quality_raw",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.air_quality_raw,
    ),
    OpenixSensorDescription(
        key="ambient_light",
        translation_key="ambient_light",
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda d: d.state.ambient_light,
    ),
    OpenixSensorDescription(
        key="filter_hours",
        translation_key="filter_hours",
        native_unit_of_measurement=UnitOfTime.HOURS,
        device_class=SensorDeviceClass.DURATION,
        state_class=SensorStateClass.TOTAL_INCREASING,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda d: d.state.filter_hours,
    ),
    OpenixSensorDescription(
        key="wifi_firmware",
        translation_key="wifi_firmware",
        entity_category=EntityCategory.DIAGNOSTIC,
        entity_registry_enabled_default=False,
        value_fn=lambda d: d.state.wifi_version,
    ),
    OpenixSensorDescription(
        key="mcu_firmware",
        translation_key="mcu_firmware",
        entity_category=EntityCategory.DIAGNOSTIC,
        entity_registry_enabled_default=False,
        value_fn=lambda d: d.state.mcu_version,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix sensor entities."""
    register_platform_devices(
        hass,
        entry,
        async_add_entities,
        lambda hub, device_id: [
            OpenixSensorEntity(hub, device_id, desc) for desc in SENSOR_DESCRIPTIONS
        ],
    )


class OpenixSensorEntity(OpenixEntity, SensorEntity):
    """Sensor entity backed by live local C545 telemetry."""

    entity_description: OpenixSensorDescription

    def __init__(
        self,
        hub: OpenixHub,
        device_id: str,
        description: OpenixSensorDescription,
    ) -> None:
        super().__init__(hub, device_id, description.key)
        self.entity_description = description

    @property
    def native_value(self) -> Any:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return self.entity_description.value_fn(dev)
