"""A start that fails must leave the saved purifier records as they are."""

from __future__ import annotations

import asyncio
import copy

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from custom_components.openix import issues
from custom_components.openix.certs import STORAGE_KEY, OpenixCertStore
from custom_components.openix.const import STATE_STORAGE_KEY
from custom_components.openix.mqtt_server import OpenixMqttServer

from conftest import async_setup_openix
from openix_harness import DEVICE_ID, FakePurifier, wait_for


async def _fail(*_args, **_kwargs):
    raise OSError("simulated failure")


def _break_certificate_loading(patch: pytest.MonkeyPatch) -> None:
    patch.setattr(OpenixCertStore, "async_load", _fail)


def _break_the_broker(patch: pytest.MonkeyPatch) -> None:
    patch.setattr(OpenixMqttServer, "async_start", _fail)


def _break_record_loading(patch: pytest.MonkeyPatch) -> None:
    load = Store.async_load

    async def _load(self: Store):
        return await (_fail() if self.key == STATE_STORAGE_KEY else load(self))

    patch.setattr(Store, "async_load", _load)


@pytest.mark.parametrize(
    "break_start", [_break_certificate_loading, _break_the_broker, _break_record_loading]
)
async def test_a_failed_start_leaves_the_saved_purifier_records_untouched(
    hass: HomeAssistant, hass_storage, config_entry, online, entities, break_start
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="02")
    await hass.services.async_call(
        "switch",
        "turn_off",
        {"entity_id": entities.id("switch", "restore_after_power_loss")},
        blocking=True,
    )
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    await hass.async_block_till_done()
    saved = copy.deepcopy(hass_storage[STATE_STORAGE_KEY])
    assert saved["data"]["devices"][DEVICE_ID]["cert"]

    with pytest.MonkeyPatch.context() as patch:
        break_start(patch)
        assert not await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.SETUP_RETRY
    assert hass_storage[STATE_STORAGE_KEY] == saved

    # The next attempt works with everything that was saved
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    hub = await async_setup_openix(hass, config_entry)
    device = hub.devices[DEVICE_ID]
    assert (device.state.power, device.restore_after_power_loss) == (True, False)
    pin = hub.certificate_pin(DEVICE_ID)
    assert pin is not None and pin.origin == "paired"
    await purifier.connect()
    await wait_for(lambda: device.connected)


@pytest.mark.parametrize(
    ("break_start", "file"),
    [(_break_certificate_loading, STORAGE_KEY), (_break_record_loading, STATE_STORAGE_KEY)],
)
async def test_no_purifier_can_connect_while_a_saved_file_cannot_be_read(
    hass: HomeAssistant, config_entry, ports, break_start, file: str
) -> None:
    # Without the records, any certificate for a known MAC would be adopted as that purifier's
    with pytest.MonkeyPatch.context() as patch:
        break_start(patch)
        assert not await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.SETUP_RETRY
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", ports[0])

    # The reason names the file, not the port, and does not lead to the port's repair issue
    reason = str(config_entry.reason)
    assert file in reason and "simulated failure" in reason
    assert str(ports[0]) not in reason
    assert issues._FIRST_START_FAILURE_KEY not in hass.data
