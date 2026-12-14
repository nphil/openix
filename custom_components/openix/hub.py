"""Central Openix hub coordinating certificates, mTLS MQTT broker, and pairing."""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import secrets
import socket
import struct
import time
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.storage import Store

from .auth_server import OpenixAuthServer
from .certs import CertStatus, OpenixCertStore, STORAGE_KEY, STORAGE_VERSION
from .const import (
    ATTR_FAN,
    ATTR_MODE,
    ATTR_PLASMA,
    ATTR_POWER,
    CERT_CHECK_INTERVAL_S,
    DEFAULT_AUTH_PORT,
    DEFAULT_MQTT_HOST,
    DEFAULT_MQTT_PORT,
    DEFAULT_PAIRING_TIMEOUT_S,
    DOMAIN,
    FAN_SPEED_TO_CODE,
    MODE_AUTO,
    MODE_MANUAL,
    SIGNAL_DEVICE_NEW,
    SIGNAL_DEVICE_UPDATE,
    SIGNAL_PAIRING_UPDATE,
)
from .mqtt_server import OpenixDevice, OpenixMqttServer

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class DnsCheckResult:
    """Result of verifying local DNS resolution for the broker hostname."""

    hostname: str
    resolved_ips: list[str]
    expected_ip: str
    matches_ha: bool
    resolver_used: str = "system"
    error: str | None = None


def check_port_available(port: int, host: str = "0.0.0.0") -> tuple[bool, str | None]:
    """Test whether a local TCP port can be bound and listened on right now."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
        sock.listen(1)
        return True, None
    except OSError as err:
        return False, str(err)
    finally:
        sock.close()


def pick_free_port(preferred: int, host: str = "0.0.0.0", span: int = 20) -> int:
    """Return preferred port if free, otherwise the first free port in [preferred..preferred+span]."""
    for candidate in range(preferred, min(65535, preferred + span) + 1):
        ok, _ = check_port_available(candidate, host=host)
        if ok:
            return candidate
    return preferred


def detect_default_gateway_ipv4() -> str | None:
    """Read Linux default IPv4 gateway from /proc/net/route (e.g. 192.168.1.1)."""
    try:
        with open("/proc/net/route", encoding="utf-8") as fh:
            for line in fh.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw_hex = parts[2]
                    if len(gw_hex) == 8:
                        raw = bytes.fromhex(gw_hex)
                        # /proc/net/route stores IPv4 in host byte order (little-endian on x86/arm)
                        return socket.inet_ntoa(raw[::-1])
    except OSError:
        pass
    return None


def _encode_dns_a_query(hostname: str, txid: int) -> bytes:
    """Encode a minimal RFC 1035 UDP DNS query for an IPv4 A record."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in hostname.strip(".").split("."):
        raw = label.encode("ascii")
        qname.append(len(raw))
        qname.extend(raw)
    qname.append(0)
    return header + bytes(qname) + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN


def _skip_dns_name(buf: bytes, offset: int) -> int:
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("Truncated DNS name")


def _parse_dns_a_response(buf: bytes, expected_txid: int) -> tuple[int, list[str]]:
    """Parse RFC 1035 DNS response -> (rcode, [ipv4_strings])."""
    if len(buf) < 12:
        raise ValueError("DNS response too short")
    txid, flags, qdcount, ancount, _, _ = struct.unpack_from("!HHHHHH", buf, 0)
    if txid != expected_txid:
        raise ValueError("DNS transaction ID mismatch")
    rcode = flags & 0x0F
    off = 12
    for _ in range(qdcount):
        off = _skip_dns_name(buf, off) + 4
    ips: list[str] = []
    for _ in range(ancount):
        off = _skip_dns_name(buf, off)
        if off + 10 > len(buf):
            break
        rtype, rclass, _, rdlen = struct.unpack_from("!HHIH", buf, off)
        off += 10
        if off + rdlen > len(buf):
            break
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(buf[off : off + 4]))
        off += rdlen
    return rcode, sorted(set(ips))


def _query_udp_dns_a(hostname: str, nameserver: str, timeout_s: float = 2.5) -> tuple[int, list[str]]:
    txid = secrets.randbits(16)
    query = _encode_dns_a_query(hostname, txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout_s)
        sock.sendto(query, (nameserver, 53))
        data, _ = sock.recvfrom(1500)
        return _parse_dns_a_response(data, txid)
    finally:
        sock.close()


def detect_local_ipv4() -> str:
    """Best-effort detection of Home Assistant's primary LAN IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "192.168.1.x"


async def async_check_dns(hostname: str, expected_ip: str | None = None) -> DnsCheckResult:
    """Resolve hostname live against the LAN router first (bypassing hassio_dns cache)."""
    expected = expected_ip or detect_local_ipv4()
    gateway = detect_default_gateway_ipv4()

    # 1. Direct query to LAN gateway/router DNS avoids hassio_dns's 30-min NXDOMAIN cache.
    #    Only short-circuit on a match; if the gateway doesn't have the record (e.g. user
    #    runs Pi-hole or AdGuard Home on a separate IP), fall through to the system resolver.
    gw_note: str | None = None
    if gateway:
        try:
            rcode, ips = await asyncio.to_thread(_query_udp_dns_a, hostname, gateway)
            if expected in ips:
                return DnsCheckResult(
                    hostname=hostname,
                    resolved_ips=ips,
                    expected_ip=expected,
                    matches_ha=True,
                    resolver_used=f"router ({gateway})",
                    error=None,
                )
            if ips:
                gw_note = f"Router {gateway} returned {', '.join(ips)}"
            elif rcode == 3:
                gw_note = f"Router {gateway} returned NXDOMAIN"
        except OSError:
            pass

    # 2. Fallback to system resolver (covers Pi-hole, AdGuard Home, custom DNS servers)
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
            timeout=5.0,
        )
        ips = sorted({str(item[4][0]) for item in infos if item[4]})
    except asyncio.TimeoutError:
        return DnsCheckResult(
            hostname=hostname,
            resolved_ips=[],
            expected_ip=expected,
            matches_ha=False,
            resolver_used="system",
            error=gw_note or "DNS lookup timed out",
        )
    except OSError as err:
        return DnsCheckResult(
            hostname=hostname,
            resolved_ips=[],
            expected_ip=expected,
            matches_ha=False,
            resolver_used="system",
            error=gw_note or str(err),
        )

    return DnsCheckResult(
        hostname=hostname,
        resolved_ips=ips,
        expected_ip=expected,
        matches_ha=expected in ips,
        resolver_used="system",
        error=None if ips else (gw_note or "No IPv4 A record returned"),
    )


class OpenixHub:
    """Manages local TLS 1.2 mTLS MQTT broker, on-demand /auth pairing, and cert renewal."""

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        mqtt_host: str = DEFAULT_MQTT_HOST,
        mqtt_port: int = DEFAULT_MQTT_PORT,
        auth_port: int = DEFAULT_AUTH_PORT,
    ) -> None:
        self.hass = hass
        self.mqtt_host = mqtt_host
        self.mqtt_port = mqtt_port
        self.auth_port = auth_port

        self.cert_store = OpenixCertStore(
            Store(hass, STORAGE_VERSION, STORAGE_KEY)
        )
        self.mqtt_server = OpenixMqttServer(
            self.cert_store,
            bind_host=mqtt_host,
            port=mqtt_port,
            on_device_new=self._on_device_new,
            on_device_update=self._on_device_update,
            on_pairing_device_connected=self._on_pairing_device_connected,
        )
        self.auth_server = OpenixAuthServer(
            self.cert_store,
            bind_host=mqtt_host,
            port=auth_port,
            on_event=self._record_pairing_event,
        )

        self._renewal_task: asyncio.Task[Any] | None = None
        self._pairing_timeout_task: asyncio.Task[Any] | None = None
        self._pairing_deadline: float = 0.0
        self._pairing_events: deque[dict[str, Any]] = deque(maxlen=40)
        self._newly_paired_ids: list[str] = []

    @property
    def devices(self) -> dict[str, OpenixDevice]:
        return self.mqtt_server.devices

    @property
    def auth_url(self) -> str:
        host = self.cert_store.broker_host
        if self.auth_port == 443:
            return f"https://{host}/auth"
        return f"https://{host}:{self.auth_port}/auth"

    @property
    def pairing_active(self) -> bool:
        return self.auth_server.is_running

    def seed_device(
        self,
        device_id: str,
        *,
        mac_hint: str = "",
        wifi_version: str | None = None,
        mcu_version: str | None = None,
    ) -> OpenixDevice:
        return self.mqtt_server.seed_device(
            device_id,
            mac_hint=mac_hint,
            wifi_version=wifi_version,
            mcu_version=mcu_version,
        )

    async def async_start(self) -> None:
        """Load certificates, renew if near expiry, and start the mTLS MQTT broker."""
        await self.cert_store.async_load()
        status = self.cert_store.get_status()
        if not status.valid or status.needs_renewal:
            session = async_get_clientsession(self.hass)
            try:
                await self.cert_store.async_renew_if_needed(session)
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("Openix startup certificate renewal check failed: %s", err)
                status = self.cert_store.get_status()
                if not status.valid:
                    raise

        await self.mqtt_server.async_start()
        self.hass.data.setdefault(DOMAIN, {})["active_hub"] = self
        self._renewal_task = asyncio.create_task(self._renewal_loop())

    async def async_stop(self) -> None:
        """Stop background tasks, pairing listener, and mTLS MQTT broker."""
        if self._renewal_task is not None:
            self._renewal_task.cancel()
            try:
                await self._renewal_task
            except asyncio.CancelledError:
                pass
            self._renewal_task = None

        await self.async_stop_pairing()
        await self.mqtt_server.async_stop()
        if self.hass.data.get(DOMAIN, {}).get("active_hub") is self:
            self.hass.data[DOMAIN].pop("active_hub", None)

    async def _renewal_loop(self) -> None:
        """Background task that checks twice daily and auto-renews certificates cleanly."""
        while True:
            try:
                await asyncio.sleep(CERT_CHECK_INTERVAL_S)
                await self.async_renew_certificate(force=False)
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("Openix automatic certificate renewal check failed: %s", err)

    async def async_renew_certificate(self, *, force: bool = False) -> bool:
        """Renew the broker certificate if due (or forced) and reload TLS listeners."""
        session = async_get_clientsession(self.hass)
        renewed = await self.cert_store.async_renew_if_needed(session, force=force)
        if renewed:
            await self.mqtt_server.async_reload_tls()
            _LOGGER.info("Openix broker certificate renewed and loaded cleanly")
        return renewed

    def get_cert_status(self) -> CertStatus:
        return self.cert_store.get_status()

    # ------------------------------------------------------------------
    # Pairing window lifecycle & live guided status
    # ------------------------------------------------------------------

    def _record_pairing_event(
        self, level: str, message: str, meta: dict[str, Any] | None = None
    ) -> None:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self._pairing_events.append(
            {"time": stamp, "level": level, "message": message, "meta": meta or {}}
        )
        async_dispatcher_send(self.hass, SIGNAL_PAIRING_UPDATE)

    async def async_start_pairing(self, timeout_s: int = DEFAULT_PAIRING_TIMEOUT_S) -> None:
        """Open a temporary local HTTPS /auth window so a new purifier can onboard."""
        self._newly_paired_ids.clear()
        if self._pairing_timeout_task is not None:
            self._pairing_timeout_task.cancel()
            self._pairing_timeout_task = None

        await self.auth_server.async_start()
        self._pairing_deadline = time.monotonic() + float(timeout_s)

        async def _auto_close() -> None:
            try:
                await asyncio.sleep(float(timeout_s))
                self._record_pairing_event(
                    "info", "Pairing window expired automatically."
                )
                await self.auth_server.async_stop()
            except asyncio.CancelledError:
                raise

        self._pairing_timeout_task = asyncio.create_task(_auto_close())

    async def async_stop_pairing(self) -> None:
        """Close the temporary local HTTPS /auth listener."""
        if self._pairing_timeout_task is not None:
            self._pairing_timeout_task.cancel()
            self._pairing_timeout_task = None
        self._pairing_deadline = 0.0
        await self.auth_server.async_stop()

    def get_pairing_snapshot(self) -> dict[str, Any]:
        """Return a non-secret live status snapshot for the HA wizard and /openix/pair."""
        remaining = (
            max(0, int(self._pairing_deadline - time.monotonic()))
            if self.pairing_active
            else 0
        )
        return {
            "active": self.pairing_active,
            "remaining_s": remaining,
            "broker_host": self.cert_store.broker_host,
            "mqtt_port": self.mqtt_port,
            "auth_url": self.auth_url,
            "newly_paired": list(self._newly_paired_ids),
            "connected_devices": [
                d.mac_hint or d.device_id for d in self.devices.values() if d.connected
            ],
            "events": list(self._pairing_events),
        }

    # ------------------------------------------------------------------
    # Device event callbacks & low-latency control helpers
    # ------------------------------------------------------------------

    def _on_device_new(self, dev: OpenixDevice) -> None:
        async_dispatcher_send(self.hass, SIGNAL_DEVICE_NEW, dev.device_id)

    def _on_device_update(self, dev: OpenixDevice) -> None:
        async_dispatcher_send(self.hass, f"{SIGNAL_DEVICE_UPDATE}_{dev.device_id}")

    def _on_pairing_device_connected(self, dev: OpenixDevice) -> None:
        if not self.pairing_active:
            return
        label = dev.mac_hint or dev.device_id
        if dev.device_id not in self._newly_paired_ids:
            self._newly_paired_ids.append(dev.device_id)
        self._record_pairing_event(
            "info",
            f"Purifier {label} ({dev.peer_ip}) connected over strict local mTLS! Ready in Home Assistant.",
            {"stage": "mqtt_connected", "device_id": dev.device_id, "mac": dev.mac_hint},
        )

    async def async_set_power(self, device_id: str, on: bool) -> bool:
        return await self.mqtt_server.async_send_command(
            device_id, ATTR_POWER, "1" if on else "0"
        )

    async def async_set_mode(self, device_id: str, mode: str) -> bool:
        code = "01" if mode == MODE_AUTO else "02"
        return await self.mqtt_server.async_send_command(device_id, ATTR_MODE, code)

    async def async_set_fan_speed(self, device_id: str, speed: str) -> bool:
        code = FAN_SPEED_TO_CODE.get(speed)
        if not code:
            raise ValueError(f"Unsupported fan speed: {speed!r}")
        dev = self.devices.get(device_id)
        # If powered off, power on first so speed change applies cleanly
        if dev and not dev.state.power:
            await self.async_set_power(device_id, True)
        # Switching from Auto to a manual speed (especially the same speed) requires Manual mode
        if dev and speed != "sleep" and dev.state.mode == MODE_AUTO:
            await self.async_set_mode(device_id, MODE_MANUAL)
        return await self.mqtt_server.async_send_command(device_id, ATTR_FAN, code)

    async def async_set_plasmawave(self, device_id: str, on: bool) -> bool:
        return await self.mqtt_server.async_send_command(
            device_id, ATTR_PLASMA, "1" if on else "0"
        )
