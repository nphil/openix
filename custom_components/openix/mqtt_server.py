"""In-process pure-Python TLS 1.2 mTLS MQTT 3.1.1 broker for Winix C545 purifiers.

Supports multiple C545 units simultaneously with:
- Strict mTLS (`CERT_REQUIRED`) against Home Assistant's Openix Local Device CA
- TLS 1.2 static RSA (`AES128-SHA256:AES256-SHA256`) with 35 s handshake timeout
  (WFM60-SFP201 takes ~14.5 s to sign its RSA-2048 CertificateVerify)
- TCP_NODELAY + serialized per-device QoS 1 A211 command queue for ~111 ms round-trip
- Live SSLContext hot-reload when broker certificates renew
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
import json
import logging
import socket
import ssl
import time
from typing import Any

from .certs import OpenixCertStore
from .const import (
    DEFAULT_CLIENT_IDLE_TIMEOUT_S,
    DEFAULT_COMMAND_TIMEOUT_S,
    DEFAULT_HANDSHAKE_TIMEOUT_S,
    MAX_CLIENT_IDLE_TIMEOUT_S,
    POWER_OUTAGE_BOOT_WINDOW_S,
)
from .protocol import (
    CONTROL_TOPIC_RE,
    MQTT_CONNECT,
    MQTT_DISCONNECT,
    MQTT_PINGREQ,
    MQTT_PUBACK,
    MQTT_PUBLISH,
    MQTT_PUBREL,
    MQTT_SUBSCRIBE,
    MQTT_UNSUBSCRIBE,
    PurifierState,
    apply_winix_event,
    build_a211_command,
    build_mqtt_connack,
    build_mqtt_pingresp,
    build_mqtt_puback,
    build_mqtt_pubcomp,
    build_mqtt_publish,
    build_mqtt_pubrec,
    build_mqtt_suback,
    build_mqtt_unsuback,
    parse_mqtt_connect,
    parse_mqtt_publish,
    parse_mqtt_subscribe,
    read_mqtt_packet,
)

_LOGGER = logging.getLogger(__name__)


@dataclass
class _PendingCommand:
    attr_key: str
    attr_value: str
    sent_at: float
    future: asyncio.Future[bool]


@dataclass(frozen=True)
class PowerOutageSnapshot:
    """Pre-outage operating state to restore after a cold boot."""

    mode: str
    fan_speed: str
    plasmawave: bool


@dataclass
class OpenixDevice:
    """Live connection and decoded state for one Winix C545 purifier."""

    device_id: str
    device_group: str = "Air01"
    model_id: str = "C545"
    mac_hint: str = ""
    client_cn: str = ""
    peer_ip: str = ""
    control_topic: str = ""
    connected: bool = False
    last_seen: float = 0.0
    state: PurifierState = field(default_factory=PurifierState)
    restore_after_power_loss: bool = True
    session_connected_at: float = 0.0
    session_saw_a240: bool = False
    session_saw_a210: bool = False
    session_first_a210_off: bool = False
    resume_candidate: PowerOutageSnapshot | None = None
    writer: asyncio.StreamWriter | None = None
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    cmd_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pending: _PendingCommand | None = None
    next_packet_id: int = 1

    @property
    def has_status(self) -> bool:
        return self.state.has_status

    @property
    def short_id(self) -> str:
        raw = self.mac_hint or self.device_id
        clean = "".join(ch for ch in raw if ch.isalnum())
        return clean[-4:].upper() if len(clean) >= 4 else raw.upper()

    def alloc_packet_id(self) -> int:
        pid = self.next_packet_id
        self.next_packet_id = (pid % 65535) + 1
        return pid


def _extract_peer_cn(ssl_obj: Any) -> str:
    if ssl_obj is None:
        return ""
    try:
        cert = ssl_obj.getpeercert()
    except Exception:  # noqa: BLE001
        return ""
    if not isinstance(cert, dict):
        return ""
    for rdn in cert.get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                return str(val)
    return ""


def _mac_from_cn(cn: str) -> str:
    if cn.lower().startswith("openix-") and len(cn) == 19:
        raw = cn[7:].upper()
        if all(ch in "0123456789ABCDEF" for ch in raw):
            return ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    return ""


def _configure_client_socket(raw_sock: Any) -> None:
    """Enable low-latency TCP_NODELAY and fast dead-peer detection via TCP keepalive."""
    if raw_sock is None:
        return
    for level, opt, val in (
        (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPIDLE", None), 30),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPINTVL", None), 10),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPCNT", None), 3),
        # Detect half-open dead sockets quickly when sending a command (15 s on Linux)
        (socket.IPPROTO_TCP, getattr(socket, "TCP_USER_TIMEOUT", None), 15000),
    ):
        if opt is None:
            continue
        try:
            raw_sock.setsockopt(level, opt, val)
        except OSError:
            pass


class OpenixMqttServer:
    """Pure-Python multi-device TLS 1.2 mTLS MQTT 3.1.1 broker."""

    def __init__(
        self,
        cert_store: OpenixCertStore,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 8884,
        on_device_new: Callable[[OpenixDevice], None] | None = None,
        on_device_update: Callable[[OpenixDevice], None] | None = None,
        on_pairing_device_connected: Callable[[OpenixDevice], None] | None = None,
        on_power_outage_boot: Callable[[OpenixDevice, PowerOutageSnapshot], None] | None = None,
    ) -> None:
        self._certs = cert_store
        self.bind_host = bind_host
        self.port = port
        self._on_device_new = on_device_new
        self._on_device_update = on_device_update
        self._on_pairing_device_connected = on_pairing_device_connected
        self._on_power_outage_boot = on_power_outage_boot
        self.devices: dict[str, OpenixDevice] = {}
        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: set[asyncio.Task[Any]] = set()

    @property
    def is_running(self) -> bool:
        return self._server is not None

    def seed_device(
        self,
        device_id: str,
        *,
        mac_hint: str = "",
        wifi_version: str | None = None,
        mcu_version: str | None = None,
        restored_state: PurifierState | None = None,
        restore_after_power_loss: bool | None = None,
    ) -> OpenixDevice:
        """Pre-register a known purifier from storage / HA device registry on startup."""
        dev = self.devices.get(device_id)
        if dev is None:
            dev = OpenixDevice(device_id=device_id, mac_hint=mac_hint)
            self.devices[device_id] = dev
        elif mac_hint and not dev.mac_hint:
            dev.mac_hint = mac_hint

        if restored_state is not None and not dev.state.has_status:
            dev.state = restored_state
        if restore_after_power_loss is not None:
            dev.restore_after_power_loss = restore_after_power_loss
        if wifi_version and not dev.state.wifi_version:
            dev.state.wifi_version = wifi_version
        if mcu_version and not dev.state.mcu_version:
            dev.state.mcu_version = mcu_version
        return dev

    async def async_start(self) -> None:
        """Start the TLS 1.2 mTLS MQTT listener."""
        if self._server is not None:
            return
        ssl_ctx = await self._certs.async_build_ssl_context(require_client_cert=True)
        self._server = await asyncio.start_server(
            self._client_connected,
            host=self.bind_host,
            port=self.port,
            ssl=ssl_ctx,
            ssl_handshake_timeout=DEFAULT_HANDSHAKE_TIMEOUT_S,
            reuse_address=True,
        )
        _LOGGER.info(
            "Openix mTLS MQTT broker listening on %s:%s (TLS 1.2, strict Device CA)",
            self.bind_host,
            self.port,
        )

    async def async_reload_tls(self) -> None:
        """Restart the listening socket with a newly renewed server certificate.

        Cleanly disconnects active purifier sockets first (avoiding Python 3.12+
        server.wait_closed() deadlock) so purifiers immediately reconnect with the new cert.
        """
        _LOGGER.info("Reloading Openix mTLS MQTT broker with renewed server certificate")
        await self.async_stop()
        await self.async_start()

    async def async_stop(self) -> None:
        """Stop the broker and cleanly disconnect all active purifier sockets."""
        server = self._server
        self._server = None
        if server is not None:
            server.close()
            if hasattr(server, "close_clients"):
                server.close_clients()

        for task in list(self._active_tasks):
            task.cancel()
        for dev in self.devices.values():
            if dev.writer is not None:
                await self._close_writer(dev.writer)
                dev.writer = None
            if dev.connected:
                dev.connected = False
                self._fail_pending(dev)
                if self._on_device_update:
                    self._on_device_update(dev)

        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
        self._active_tasks.clear()

        if server is not None:
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass

    def _client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # Disable Nagle's algorithm and enable OS TCP keepalive for fast outage detection
        _configure_client_socket(writer.get_extra_info("socket"))

        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"
        ssl_obj = writer.get_extra_info("ssl_object")
        client_cn = _extract_peer_cn(ssl_obj)
        mac_hint = _mac_from_cn(client_cn)

        _LOGGER.debug(
            "Accepted mTLS connection from %s (client_cn=%s)", peer_ip, client_cn or "<none>"
        )

        bound_device: OpenixDevice | None = None
        control_topic: str | None = None
        idle_timeout = DEFAULT_CLIENT_IDLE_TIMEOUT_S

        try:
            # First packet must be CONNECT
            first = await read_mqtt_packet(reader, timeout_s=20.0)
            if first is None or first[0] != MQTT_CONNECT:
                _LOGGER.warning("Closing %s: expected MQTT CONNECT", peer_ip)
                return
            conn = parse_mqtt_connect(first[2])
            keepalive = int(conn.get("keepalive", 60))
            if keepalive > 0:
                idle_timeout = min(MAX_CLIENT_IDLE_TIMEOUT_S, max(90.0, keepalive * 2.5))
            writer.write(build_mqtt_connack(0))
            await writer.drain()

            while True:
                pkt = await read_mqtt_packet(reader, timeout_s=idle_timeout)
                if pkt is None:
                    break
                pkt_type, flags, body = pkt

                if pkt_type == MQTT_PINGREQ:
                    writer.write(build_mqtt_pingresp())
                    await writer.drain()
                    if bound_device is not None:
                        bound_device.last_seen = time.time()
                    continue

                if pkt_type == MQTT_DISCONNECT:
                    break

                if pkt_type == MQTT_PUBACK:
                    continue

                if pkt_type == MQTT_PUBREL:
                    if len(body) >= 2:
                        pid = int.from_bytes(body[:2], "big")
                        writer.write(build_mqtt_pubcomp(pid))
                        await writer.drain()
                    continue

                if pkt_type == MQTT_UNSUBSCRIBE:
                    if len(body) >= 2:
                        pid = int.from_bytes(body[:2], "big")
                        writer.write(build_mqtt_unsuback(pid))
                        await writer.drain()
                    continue

                if pkt_type == MQTT_SUBSCRIBE:
                    pid, topics = parse_mqtt_subscribe(body)
                    return_codes: list[int] = []
                    for topic, qos in topics:
                        m = CONTROL_TOPIC_RE.match(topic)
                        if m:
                            group_id, dev_id = m.group(1), m.group(2)
                            control_topic = topic
                            bound_device = self._bind_device(
                                device_id=dev_id,
                                device_group=group_id,
                                control_topic=topic,
                                writer=writer,
                                peer_ip=peer_ip,
                                client_cn=client_cn,
                                mac_hint=mac_hint,
                            )
                            return_codes.append(min(qos, 1))
                        else:
                            _LOGGER.warning("Rejected unexpected MQTT subscribe topic: %s", topic)
                            return_codes.append(0x80)
                    writer.write(build_mqtt_suback(pid, return_codes))
                    await writer.drain()
                    continue

                if pkt_type == MQTT_PUBLISH:
                    topic, qos, pid, payload = parse_mqtt_publish(flags, body)
                    if qos == 1 and pid is not None:
                        writer.write(build_mqtt_puback(pid))
                        await writer.drain()
                    elif qos == 2 and pid is not None:
                        writer.write(build_mqtt_pubrec(pid))
                        await writer.drain()

                    bound_device = self._handle_publish(
                        topic=topic,
                        payload=payload,
                        bound_device=bound_device,
                        control_topic=control_topic,
                        writer=writer,
                        peer_ip=peer_ip,
                        client_cn=client_cn,
                        mac_hint=mac_hint,
                    )
                    continue

        except asyncio.TimeoutError:
            _LOGGER.info(
                "Purifier %s (%s) timed out after %.0fs idle",
                bound_device.device_id if bound_device else "unknown",
                peer_ip,
                idle_timeout,
            )
        except asyncio.CancelledError:
            raise
        except (asyncio.IncompleteReadError, ssl.SSLError, ValueError, OSError) as err:
            _LOGGER.info(
                "Purifier %s (%s) disconnected: %s",
                bound_device.device_id if bound_device else "unknown",
                peer_ip,
                err,
            )
        finally:
            await self._close_writer(writer)
            if bound_device is not None and bound_device.writer is writer:
                bound_device.writer = None
                bound_device.connected = False
                self._fail_pending(bound_device)
                _LOGGER.info("Winix C545 %s disconnected", bound_device.device_id)
                if self._on_device_update:
                    self._on_device_update(bound_device)

    def _bind_device(
        self,
        *,
        device_id: str,
        device_group: str,
        control_topic: str,
        writer: asyncio.StreamWriter,
        peer_ip: str,
        client_cn: str,
        mac_hint: str,
    ) -> OpenixDevice:
        is_new = device_id not in self.devices
        dev = self.devices.get(device_id)
        if dev is None:
            dev = OpenixDevice(device_id=device_id)
            self.devices[device_id] = dev

        # Close any superseded socket cleanly
        if dev.writer is not None and dev.writer is not writer:
            old_writer = dev.writer
            asyncio.create_task(self._close_writer(old_writer))
            self._fail_pending(dev)

        dev.device_group = device_group
        dev.control_topic = control_topic
        dev.writer = writer
        dev.peer_ip = peer_ip
        dev.client_cn = client_cn
        if mac_hint:
            dev.mac_hint = mac_hint
        dev.connected = True
        dev.last_seen = time.time()
        dev.session_connected_at = time.monotonic()
        dev.session_saw_a240 = False
        dev.session_saw_a210 = False
        dev.session_first_a210_off = False
        # Snapshot pre-disconnect running state so a cold boot after power loss can resume cleanly
        if dev.state.has_status and dev.state.power:
            dev.resume_candidate = PowerOutageSnapshot(
                mode=dev.state.mode,
                fan_speed=dev.state.fan_speed,
                plasmawave=dev.state.plasmawave,
            )
        else:
            dev.resume_candidate = None

        _LOGGER.info(
            "Winix C545 %s subscribed from %s (cn=%s)",
            device_id,
            peer_ip,
            client_cn or "<none>",
        )
        if is_new and self._on_device_new:
            self._on_device_new(dev)
        if self._on_device_update:
            self._on_device_update(dev)
        if self._on_pairing_device_connected:
            self._on_pairing_device_connected(dev)
        return dev

    def _handle_publish(
        self,
        *,
        topic: str,
        payload: bytes,
        bound_device: OpenixDevice | None,
        control_topic: str | None,
        writer: asyncio.StreamWriter,
        peer_ip: str,
        client_cn: str,
        mac_hint: str,
    ) -> OpenixDevice | None:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return bound_device

        if not isinstance(data, dict):
            return bound_device
        header = data.get("header")
        values = data.get("values")
        if not isinstance(header, dict) or not isinstance(values, dict):
            return bound_device

        dev_id = header.get("deviceId")
        dev_group = values.get("deviceGroup")
        model_id = values.get("modelId")
        api_no = str(values.get("apiNo", ""))
        if not dev_id or not dev_group or model_id != "C545":
            return bound_device

        suffix = f"{dev_group}/C545/{dev_id}"
        expected_control = f"Winix/Control/{suffix}"
        if control_topic and control_topic != expected_control:
            return bound_device

        if bound_device is None:
            bound_device = self._bind_device(
                device_id=str(dev_id),
                device_group=str(dev_group),
                control_topic=expected_control,
                writer=writer,
                peer_ip=peer_ip,
                client_cn=client_cn,
                mac_hint=mac_hint,
            )

        bound_device.last_seen = time.time()

        if topic == f"Winix/Conn/{suffix}" and api_no == "A100":
            _LOGGER.debug("Winix C545 %s ready (A100)", bound_device.device_id)
            if self._on_device_update:
                self._on_device_update(bound_device)
            return bound_device

        if topic != f"Winix/Event/{suffix}":
            return bound_device

        attrs = values.get("attributes")
        if not isinstance(attrs, dict):
            return bound_device

        matched = apply_winix_event(bound_device.state, api_no, attrs)

        # Detect cold boot after a power outage: Winix C545 emits A240 (version/lifetime,
        # sent only on boot) AND an initial A210 with A02="0" (hardware defaults to OFF).
        within_boot = (
            time.monotonic() - bound_device.session_connected_at
        ) <= POWER_OUTAGE_BOOT_WINDOW_S
        if api_no == "A240" and within_boot:
            bound_device.session_saw_a240 = True
        elif api_no == "A210":
            if not bound_device.session_saw_a210:
                bound_device.session_saw_a210 = True
                if bound_device.state.power:
                    bound_device.resume_candidate = None
                elif within_boot:
                    bound_device.session_first_a210_off = True
            else:
                bound_device.resume_candidate = None

        if (
            bound_device.resume_candidate is not None
            and bound_device.session_saw_a240
            and bound_device.session_first_a210_off
        ):
            snapshot = bound_device.resume_candidate
            bound_device.resume_candidate = None
            if bound_device.restore_after_power_loss and self._on_power_outage_boot:
                self._on_power_outage_boot(bound_device, snapshot)

        # Complete awaiting command confirmation immediately on matching A210
        pending = bound_device.pending
        if pending and api_no == "A210" and matched.get(pending.attr_key) == pending.attr_value:
            elapsed_ms = int((time.monotonic() - pending.sent_at) * 1000)
            bound_device.state.last_command_latency_ms = elapsed_ms
            bound_device.pending = None
            if not pending.future.done():
                pending.future.set_result(True)
            _LOGGER.debug(
                "Winix C545 %s confirmed %s=%s in %d ms",
                bound_device.device_id,
                pending.attr_key,
                pending.attr_value,
                elapsed_ms,
            )

        if self._on_device_update:
            self._on_device_update(bound_device)
        return bound_device

    async def async_send_command(
        self,
        device_id: str,
        attr_key: str,
        attr_value: str,
        *,
        timeout_s: float = DEFAULT_COMMAND_TIMEOUT_S,
    ) -> bool:
        """Send a serialized QoS 1 A211 command and wait for matching A210 confirmation."""
        dev = self.devices.get(device_id)
        if dev is None or not dev.connected or dev.writer is None or not dev.control_topic:
            raise ConnectionError(f"Winix C545 {device_id} is not connected")

        async with dev.cmd_lock:
            if not dev.connected or dev.writer is None:
                raise ConnectionError(f"Winix C545 {device_id} disconnected before send")
            # Explicit user/automation commands always supersede any pending outage resume
            dev.resume_candidate = None

            payload = build_a211_command(
                dev.device_id, dev.device_group, attr_key, attr_value, model_id=dev.model_id
            )
            pid = dev.alloc_packet_id()
            packet = build_mqtt_publish(dev.control_topic, payload, qos=1, packet_id=pid)

            loop = asyncio.get_running_loop()
            fut: asyncio.Future[bool] = loop.create_future()
            pending = _PendingCommand(
                attr_key=attr_key,
                attr_value=attr_value,
                sent_at=time.monotonic(),
                future=fut,
            )
            dev.pending = pending

            try:
                async with dev.write_lock:
                    if dev.writer is None:
                        raise ConnectionError(f"Winix C545 {device_id} disconnected")
                    dev.writer.write(packet)
                    await dev.writer.drain()
                return await asyncio.wait_for(fut, timeout=timeout_s)
            except asyncio.TimeoutError:
                if dev.pending is pending:
                    dev.pending = None
                _LOGGER.warning(
                    "Winix C545 %s did not confirm %s=%s within %.1fs",
                    device_id,
                    attr_key,
                    attr_value,
                    timeout_s,
                )
                return False
            except Exception:
                if dev.pending is pending:
                    dev.pending = None
                raise

    @staticmethod
    def _fail_pending(dev: OpenixDevice) -> None:
        pending = dev.pending
        dev.pending = None
        if pending and not pending.future.done():
            pending.future.set_result(False)

    @staticmethod
    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
