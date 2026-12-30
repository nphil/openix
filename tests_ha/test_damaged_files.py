"""A damaged storage file must not look like a first installation.

Home Assistant renames a file that is not valid JSON and reports "no data". These tests use real
files: the usual `hass_storage` replaces the part of Home Assistant that does this.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers import storage

from custom_components.openix.certs import STORAGE_KEY
from custom_components.openix.const import (
    CERT_MODE_RELAY,
    CONF_CERT_MODE,
    CONF_MQTT_PORT,
    CONF_RELAY_URL,
    DEFAULT_RELAY_URL,
    STATE_STORAGE_KEY,
)
from custom_components.openix.hub import _CERT_STORE

from conftest import async_setup_openix
from openix_harness import DEVICE_ID, FakePurifier, wait_for


class _StorageFolder:
    """The part of `hass_storage` the fixtures use, on real files."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def __setitem__(self, key: str, envelope: dict[str, Any]) -> None:
        (self.folder / key).write_text(json.dumps(envelope), encoding="utf-8")

    def get(self, key: str) -> dict[str, Any] | None:
        path = self.folder / key
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def copies(self, key: str) -> list[Path]:
        return list(self.folder.glob(f"{key}.corrupt.*"))


@pytest.fixture
def hass_config_dir(tmp_path: Path) -> str:
    (tmp_path / ".storage").mkdir()
    return str(tmp_path)


@pytest.fixture
def hass_storage(hass_config_dir: str) -> _StorageFolder:
    return _StorageFolder(Path(hass_config_dir, ".storage"))


async def _stop(hass: HomeAssistant, entry) -> None:
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    hass.data.pop(_CERT_STORE)  # it keeps what it loaded until Home Assistant restarts


async def _start_fails(hass: HomeAssistant, entry) -> str:
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_RETRY
    return str(entry.reason)


async def _start_works(hass: HomeAssistant, entry):
    assert await hass.config_entries.async_unload(entry.entry_id)
    return await async_setup_openix(hass, entry)


@pytest.mark.parametrize("kept", [0, 200], ids=["empty", "cut off"])
@pytest.mark.parametrize("file", [STORAGE_KEY, STATE_STORAGE_KEY])
async def test_openix_waits_for_a_damaged_file_to_be_restored(
    hass: HomeAssistant, hass_storage: _StorageFolder, config_entry, online, file: str, kept: int
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await _stop(hass, config_entry)
    path = hass_storage.folder / file
    good = path.read_text(encoding="utf-8")
    path.write_text(good[:kept], encoding="utf-8")

    # Home Assistant has moved the file away by the second attempt, and that must not help
    for _attempt in range(2):
        reason = await _start_fails(hass, config_entry)
        (copy,) = hass_storage.copies(file)
        assert copy.name in reason
        assert not path.exists(), "nothing new was saved in its place"

    path.write_text(good, encoding="utf-8")
    hub = await _start_works(hass, config_entry)
    pin = hub.certificate_pin(DEVICE_ID)
    assert pin is not None and pin.origin == "paired"
    await purifier.connect()
    await wait_for(lambda: hub.devices[DEVICE_ID].connected)


async def test_deleting_the_damaged_copy_lets_openix_start_without_it(
    hass: HomeAssistant, hass_storage: _StorageFolder, config_entry, online
) -> None:
    await online(A02="1")
    await _stop(hass, config_entry)
    (hass_storage.folder / STATE_STORAGE_KEY).write_text("", encoding="utf-8")
    await _start_fails(hass, config_entry)

    for copy in hass_storage.copies(STATE_STORAGE_KEY):
        copy.unlink()
    hub = await _start_works(hass, config_entry)
    assert list(hub.devices) == [DEVICE_ID]


async def test_a_copy_left_from_an_earlier_time_does_not_matter_while_the_file_is_there(
    hass: HomeAssistant, hass_storage: _StorageFolder, config_entry, online
) -> None:
    await online(A02="1")
    await _stop(hass, config_entry)
    for file in (STORAGE_KEY, STATE_STORAGE_KEY):
        (hass_storage.folder / f"{file}.corrupt.2026-01-01").write_text("", encoding="utf-8")
    await async_setup_openix(hass, config_entry)


async def test_reconfigure_does_not_replace_damaged_certificates_either(
    hass: HomeAssistant, hass_storage: _StorageFolder, config_entry, online, authority
) -> None:
    await online(A02="1")
    await _stop(hass, config_entry)
    (hass_storage.folder / STORAGE_KEY).write_text("", encoding="utf-8")
    await _start_fails(hass, config_entry)

    flow = await config_entry.start_reconfigure_flow(hass)
    flow = await hass.config_entries.flow.async_configure(
        flow["flow_id"],
        {
            CONF_CERT_MODE: CERT_MODE_RELAY,
            CONF_MQTT_PORT: config_entry.data[CONF_MQTT_PORT],
        },
    )
    flow = await hass.config_entries.flow.async_configure(
        flow["flow_id"], {CONF_RELAY_URL: DEFAULT_RELAY_URL}
    )
    assert flow["errors"] == {"base": "cert_error"}
    (copy,) = hass_storage.copies(STORAGE_KEY)
    assert copy.name in flow["description_placeholders"]["error_detail"]
    assert authority.relay_calls == []
    assert hass_storage.get(STORAGE_KEY) is None


async def test_the_purifier_records_are_forced_to_disk(
    hass: HomeAssistant, hass_storage: _StorageFolder, config_entry, online, monkeypatch
) -> None:
    # A power cut is when they matter, and it can leave an empty file behind otherwise
    synced: list[str] = []
    write = storage.write_utf8_file_atomic

    def _write(filename: str, *args: Any, **kwargs: Any) -> None:
        synced.append(Path(filename).name)
        write(filename, *args, **kwargs)

    monkeypatch.setattr(storage, "write_utf8_file_atomic", _write)
    await online(A02="1")
    await _stop(hass, config_entry)
    assert STATE_STORAGE_KEY in synced
