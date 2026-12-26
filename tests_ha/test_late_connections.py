"""A purifier needs about 15 s from its certificate to its first connection and never asks again.

Whatever happens to the pairing window in that time must not lock it out, and must not let it
finish the pairing of another purifier.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from homeassistant.core import HomeAssistant

from custom_components.openix import auth_server as auth_module, issuance
from custom_components.openix.hub import OpenixHub, shared_cert_store
from custom_components.openix.runtime import get_loaded_hub

from openix_harness import FakePurifier, Pki, wait_for

FIRST_MAC, FIRST_ID = "112233445566", "112233445566_NEW0000001"
SECOND_MAC, SECOND_ID = "665544332211", "665544332211_NEXT000001"


@pytest.fixture
async def units(pki: Pki, ports: tuple[int, int]):
    pair = (
        FakePurifier(pki, ports[0], mac=FIRST_MAC, device_id=FIRST_ID),
        FakePurifier(pki, ports[0], mac=SECOND_MAC, device_id=SECOND_ID),
    )
    yield pair
    for unit in pair:
        await unit.close()


async def _pair(unit: FakePurifier, hub: OpenixHub) -> None:
    await hub.async_start_pairing()
    await unit.provision(hub.auth_port)
    await unit.connect()
    await wait_for(lambda: unit.device_id in hub.devices, message="paired")
    await hub.async_stop_pairing()


@pytest.mark.parametrize("meanwhile", ["window closed", "window replaced", "Openix restarted"])
async def test_a_new_purifier_may_connect_although_its_window_is_gone(
    hass: HomeAssistant, config_entry, hub: OpenixHub, units, meanwhile: str
) -> None:
    first, second = units
    await _pair(second, hub)
    await hub.async_start_pairing()
    await first.provision(hub.auth_port)
    if meanwhile == "window replaced":
        await hub.async_start_pairing(pair_again_id=second.device_id)
    else:
        await hub.async_stop_pairing()
    if meanwhile == "Openix restarted":
        assert await hass.config_entries.async_reload(config_entry.entry_id)
        await hass.async_block_till_done()
        hub = get_loaded_hub(hass)

    await first.connect()
    await wait_for(lambda: FIRST_ID in hub.devices, message="the new purifier is known")
    assert hub.certificate_pin(FIRST_ID).origin == "paired"
    assert first.connected
    await hub.async_stop_pairing()


async def test_a_new_purifier_that_never_used_its_certificate_cannot_join_much_later(
    hass: HomeAssistant, hub: OpenixHub, units, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, _second = units
    await hub.async_start_pairing()
    await first.provision(hub.auth_port)
    await hub.async_stop_pairing()
    later = datetime.now(timezone.utc) + timedelta(seconds=issuance.OFFER_LIFETIME_S + 5)
    monkeypatch.setattr(issuance, "_utc_now", lambda: later)

    await first.connect(announce=False)
    await wait_for(lambda: not first.connected, message="broker closed the session")
    assert FIRST_ID not in hub.devices


async def test_a_late_re_pair_does_not_finish_the_re_pairing_of_another_purifier(
    hass: HomeAssistant, hub: OpenixHub, units
) -> None:
    first, second = units
    await _pair(first, hub)
    await _pair(second, hub)
    await hub.async_start_pairing(pair_again_id=first.device_id)
    old = hub.certificate_pin(first.device_id)
    await first.provision(hub.auth_port)  # has its new certificate, not connected with it yet
    await first.drop()
    await hub.async_start_pairing(pair_again_id=second.device_id)
    waiting = asyncio.create_task(hub.async_wait_for_pairing())

    await first.connect()
    await wait_for(lambda: hub.certificate_pin(first.device_id) != old, message="new certificate taken")
    await asyncio.sleep(0.2)
    assert not waiting.done()
    assert hub.get_pairing_snapshot()["newly_paired"] == []

    await second.drop()
    await second.provision(hub.auth_port)
    await second.connect()
    assert await asyncio.wait_for(waiting, 5) == second.device_id
    await hub.async_stop_pairing()


async def test_a_purifier_refused_as_already_paired_is_answered_after_choosing_re_pair(
    hass: HomeAssistant, hub: OpenixHub, units
) -> None:
    """It keeps asking under the address it was given, so that must stay valid."""
    first, _second = units
    await _pair(first, hub)
    await hub.async_start_pairing()
    address_key = hub.window_key
    first.window_key = lambda: address_key  # set once by the helper; the unit never learns another
    path = f"/auth/register/token/{first.mac}"
    _status, reply = await first.auth_request(hub.auth_port, path, key=address_key)
    assert reply["headers"]["resultCode"] == "F100"

    await hub.async_start_pairing(pair_again_id=first.device_id)
    await first.drop()
    await first.provision(hub.auth_port)
    await first.connect()
    assert await asyncio.wait_for(hub.async_wait_for_pairing(), 5) == FIRST_ID
    await hub.async_stop_pairing()


async def test_a_window_that_is_opening_during_a_renewal_serves_the_new_certificate(
    hass: HomeAssistant, hub: OpenixHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    contexts = []
    build = hub.cert_store.async_build_ssl_context

    async def recording_build(**kwargs):
        contexts.append(await build(**kwargs))
        return contexts[-1]

    async def renewed(_session, *, force: bool = False) -> bool:
        return True

    opening, go_on = asyncio.Event(), asyncio.Event()
    start_server = asyncio.start_server

    async def slow_start_server(*args, **kwargs):
        opening.set()
        await go_on.wait()
        return await start_server(*args, **kwargs)

    monkeypatch.setattr(hub.mqtt_server, "async_reload_tls", lambda: asyncio.sleep(0))
    monkeypatch.setattr(hub.cert_store, "async_build_ssl_context", recording_build)
    monkeypatch.setattr(hub.cert_store, "async_renew_if_needed", renewed)
    monkeypatch.setattr(auth_module.asyncio, "start_server", slow_start_server)
    window = asyncio.create_task(hub.async_start_pairing())
    await opening.wait()  # the old certificate is already loaded, the listener not yet there
    renewal = asyncio.create_task(hub.async_renew_certificate(force=True))
    await asyncio.sleep(0.05)
    go_on.set()
    await asyncio.gather(window, renewal)
    assert len(contexts) == 2 and hub.auth_server._ssl_ctx is contexts[1]
    await hub.async_stop_pairing()


async def test_re_pairing_another_purifier_or_a_new_one_never_reuses_the_key(
    hass: HomeAssistant, hub: OpenixHub, units
) -> None:
    """A command copied for one purifier must not pass for the window of another one."""
    first, second = units
    await _pair(first, hub)
    await _pair(second, hub)
    seen = []
    for target in (first.device_id, second.device_id, None):
        await hub.async_start_pairing(pair_again_id=target)
        seen.append(hub.window_key)
    assert len(set(seen)) == 3
    await hub.async_stop_pairing()


async def test_a_certificate_replaced_behind_the_running_broker_is_served_at_the_next_check(
    hass: HomeAssistant, hub: OpenixHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    """For example by a renewal that was still waiting for the relay when the entry was reloaded."""
    reloads = []

    async def nothing_due(_session, *, force: bool = False) -> bool:
        return False

    async def reload() -> None:
        reloads.append(hub.cert_store.server_cert_pem)
        if len(reloads) == 1:
            raise OSError("port still in use")

    monkeypatch.setattr(hub.cert_store, "async_renew_if_needed", nothing_due)
    monkeypatch.setattr(hub.mqtt_server, "async_reload_tls", reload)
    await hub.async_renew_certificate()
    assert reloads == []

    hub.cert_store._data = {**hub.cert_store._data, "server_cert_pem": "another certificate"}
    with pytest.raises(OSError):
        await hub.async_renew_certificate()
    await hub.async_renew_certificate()  # the failed reload is tried again
    await hub.async_renew_certificate()
    assert reloads == ["another certificate"] * 2


async def test_the_hub_and_the_setup_flow_use_the_same_certificate_store(
    hass: HomeAssistant, hub: OpenixHub
) -> None:
    """A second one would order at the same time and lose the key of an order that timed out."""
    assert hub.cert_store is shared_cert_store(hass)
