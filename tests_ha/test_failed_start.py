"""A start that fails must leave the saved purifier records as they are."""

from __future__ import annotations

import asyncio
import copy

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.storage import Store

from custom_components.openix import issues
from custom_components.openix.certs import STORAGE_KEY
from custom_components.openix.const import STATE_STORAGE_KEY
from custom_components.openix.hub import _CERT_STORE
from custom_components.openix.mqtt_server import OpenixMqttServer

from conftest import async_setup_openix
from openix_harness import DEVICE_ID, FakePurifier, wait_for


def _break_the_broker(patch: pytest.MonkeyPatch) -> None:
    async def _start(self: OpenixMqttServer) -> None:
        raise OSError("simulated failure")

    patch.setattr(OpenixMqttServer, "async_start", _start)


def _break_loading(patch: pytest.MonkeyPatch, file: str) -> None:
    load = Store.async_load

    async def _load(self: Store):
        if self.key == file:
            # What a real Store makes of an OSError
            raise HomeAssistantError("simulated failure")
        return await load(self)

    patch.setattr(Store, "async_load", _load)


def _break_certificate_loading(patch: pytest.MonkeyPatch) -> None:
    _break_loading(patch, STORAGE_KEY)


def _break_record_loading(patch: pytest.MonkeyPatch) -> None:
    _break_loading(patch, STATE_STORAGE_KEY)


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
    del hass.data[_CERT_STORE]  # it keeps what it loaded until Home Assistant restarts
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


# The repair issue names deleting the file as the last resort: what it promises must be true


async def test_without_the_records_file_the_purifier_comes_back_by_itself(
    hass: HomeAssistant, hass_storage, config_entry, online
) -> None:
    purifier: FakePurifier = await online(A02="1")
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    del hass_storage[STATE_STORAGE_KEY]

    hub = await async_setup_openix(hass, config_entry)
    await purifier.connect()
    await wait_for(lambda: hub.devices[DEVICE_ID].connected)
    pin = hub.certificate_pin(DEVICE_ID)
    assert pin is not None and pin.origin == "adopted"


async def test_with_a_new_device_ca_the_purifier_can_be_paired_again_as_the_same_one(
    hass: HomeAssistant, hass_storage, config_entry, online
) -> None:
    purifier: FakePurifier = await online(A02="1")
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    # As after deleting openix.certs, except that the broker's own certificate stays: getting
    # a new one needs the relay
    del hass.data[_CERT_STORE]
    for key in ("device_ca_cert_pem", "device_ca_key_pem", "identity_key_pem"):
        del hass_storage[STORAGE_KEY]["data"][key]

    hub = await async_setup_openix(hass, config_entry)
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    try:
        await purifier.provision(hub.auth_port)
        await purifier.connect()
        await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
    finally:
        await hub.async_stop_pairing()
    assert list(hub.devices) == [DEVICE_ID]
