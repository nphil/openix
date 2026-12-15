"""The options-flow pairing wizard, driven through Home Assistant with a brand-new fake purifier."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import socket

import pytest

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import area_registry as ar, device_registry as dr

from custom_components.openix.const import DOMAIN
from custom_components.openix.hub import OpenixHub

from openix_harness import FakePurifier, Pki, wait_for

NEW_MAC, NEW_ID = "112233445566", "112233445566_new"
NEXT_MAC, NEXT_ID = "665544332211", "665544332211_next"


@pytest.fixture
def new_unit(pki: Pki, ports: tuple[int, int]) -> FakePurifier:
    return FakePurifier(pki, ports[0], mac=NEW_MAC, device_id=NEW_ID)


@pytest.fixture
def next_unit(pki: Pki, ports: tuple[int, int]) -> FakePurifier:
    return FakePurifier(pki, ports[0], mac=NEXT_MAC, device_id=NEXT_ID)


@pytest.fixture(autouse=True)
async def _close_units(new_unit: FakePurifier, next_unit: FakePurifier):
    yield
    await new_unit.close()
    await next_unit.close()


@pytest.fixture
def options(hass: HomeAssistant):
    return hass.config_entries.options


async def _select(options, flow_id: str, option: str) -> dict:
    return await options.async_configure(flow_id, {"next_step_id": option})


async def _advance(hass: HomeAssistant, flow_id: str) -> dict:
    """Let a finished progress task move the flow on, and return where it is now."""
    await hass.async_block_till_done()
    return await hass.config_entries.options.async_configure(flow_id)


async def _pair(unit: FakePurifier, hub: OpenixHub) -> None:
    """The unit fetches its certificate from /auth, then connects to the broker and reports."""
    await unit.provision(hub.auth_port)
    await unit.connect()
    await unit.report(A02="0")


@pytest.fixture
async def wizard(hass: HomeAssistant, config_entry: ConfigEntry, hub: OpenixHub, options):
    """Open the options menu and choose 'pair a new purifier'."""

    async def _start() -> tuple[str, dict]:
        menu = await options.async_init(config_entry.entry_id)
        assert menu["type"] is FlowResultType.MENU
        assert menu["step_id"] == "init"
        return menu["flow_id"], await _select(options, menu["flow_id"], "pair_purifier")

    return _start


def _devices(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, dr.DeviceEntry]:
    return {
        ident: device
        for device in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
        for domain, ident in device.identifiers
        if domain == DOMAIN
    }


async def test_pair_menu_choice_shows_progress_with_the_window_open_and_how_to_pair(
    hass: HomeAssistant, hub: OpenixHub, wizard, options
) -> None:
    flow_id, result = await wizard()
    # A dialog left open must not hold up Home Assistant (e.g. its shutdown waits for tasks)
    await asyncio.wait_for(hass.async_block_till_done(), timeout=3)

    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert result["progress_action"] == "wait_for_purifier"
    assert hub.pairing_active
    placeholders = result["description_placeholders"]
    assert placeholders["pair_url"].endswith("/openix/pair")
    assert "/openix/pair.py" in placeholders["mac_cmd"]
    assert "/openix/pair.ps1" in placeholders["win_cmd"]
    options.async_abort(flow_id)


async def test_new_purifier_moves_the_wizard_to_naming_then_pair_another_then_finish(
    hass: HomeAssistant, config_entry, hub, wizard, options, new_unit, next_unit
) -> None:
    area = ar.async_get(hass).async_create("Bedroom")
    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "name_purifier"

    result = await options.async_configure(
        flow_id, {"name": "Bedroom purifier", "area": area.id}
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "pair_next"
    device = _devices(hass, config_entry)[NEW_ID]
    assert device.name_by_user == "Bedroom purifier"
    assert device.area_id == area.id

    # Pair another: the first purifier must not be reported again
    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    await asyncio.sleep(0.3)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _pair(next_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    assert result["description_placeholders"]["short_id"] == "2211"
    result = await options.async_configure(flow_id, {"name": "Study purifier"})
    assert result["step_id"] == "pair_next"
    devices = _devices(hass, config_entry)
    assert devices[NEXT_ID].name_by_user == "Study purifier"
    assert devices[NEW_ID].name_by_user == "Bedroom purifier"

    result = await _select(options, flow_id, "pair_finish")
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "pairing_complete"
    await hass.async_block_till_done()
    assert not hub.pairing_active


async def test_already_paired_purifier_reconnecting_does_not_advance_the_wizard(
    hass: HomeAssistant, hub, online, wizard, options, new_unit
) -> None:
    paired: FakePurifier = await online(A02="0")
    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await paired.drop()
    await wait_for(lambda: not hub.devices[paired.device_id].connected)
    await paired.connect()
    await wait_for(lambda: hub.devices[paired.device_id].connected)
    await asyncio.sleep(0.3)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active

    # ...but a genuinely new purifier still does
    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    options.async_abort(flow_id)


async def test_expired_window_shows_timed_out_menu_and_try_again_reopens_it(
    hass: HomeAssistant, monkeypatch, hub, wizard, options
) -> None:
    original = OpenixHub.async_start_pairing

    async def _short_window(self: OpenixHub, timeout_s: int = 0) -> None:
        await original(self, 0.5)

    monkeypatch.setattr(OpenixHub, "async_start_pairing", _short_window)

    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await wait_for(lambda: not hub.pairing_active, message="window to expire")

    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "pairing_timed_out"
    assert set(result["menu_options"]) == {"pair_purifier", "pair_finish"}

    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    options.async_abort(flow_id)


async def test_dismissing_the_wizard_while_waiting_closes_the_window_and_stops_the_wait(
    hass: HomeAssistant, hub, wizard, options
) -> None:
    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    flow = options._progress[flow_id]
    wait_task = flow._wait_task
    assert wait_task is not None and not wait_task.done()

    options.async_abort(flow_id)
    await hass.async_block_till_done()

    assert wait_task.cancelled()
    assert not hub.pairing_active
    assert hub._pairing_timeout_task is None


async def test_busy_pairing_port_shows_an_error_and_works_once_it_is_free(
    hass: HomeAssistant, hub, wizard, options, ports
) -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("0.0.0.0", ports[1]))
    blocker.listen()
    try:
        flow_id, result = await wizard()
        assert result["type"] is FlowResultType.FORM
        assert result["step_id"] == "pair_purifier"
        assert result["errors"] == {"base": "auth_port_busy"}
        assert not hub.pairing_active
    finally:
        blocker.close()

    result = await options.async_configure(flow_id, {})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    options.async_abort(flow_id)
