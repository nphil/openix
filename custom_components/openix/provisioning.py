"""Guided browser pairing assistant & pre-configured zero-dependency script server.

Serves three Home Assistant HTTP views:
- GET /openix/pair         Clean guided setup page with live pairing log & 1-click download
- GET /openix/pair/status  Live JSON pairing timeline and newly connected devices
- GET /openix/pair.py      Self-contained Python 3 pairing script pre-filled with this HA's
                           broker hostname, auth URL, and MQTT port + automatic MAC detection
"""

from __future__ import annotations

import html
import json
from typing import TYPE_CHECKING

from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant

from .const import (
    DOMAIN,
    PAIR_PAGE_PATH,
    PAIR_PS1_PATH,
    PAIR_SCRIPT_PATH,
    PAIR_STATUS_PATH,
)

if TYPE_CHECKING:
    from .hub import OpenixHub


def render_pair_script(
    *,
    broker_host: str,
    auth_url: str,
    mqtt_port: int,
) -> str:
    """Generate a zero-dependency Python 3 SoftAP provisioning script pre-filled for this HA."""
    return f'''#!/usr/bin/env python3
"""Openix Guided Winix C545 Pairer (pre-configured for your Home Assistant).

Zero external dependencies — pure Python 3 standard library.
Works on macOS, Windows, Linux, and Android Termux.

Steps:
  1. Hold the Wi-Fi button on your Winix C545 for 3 seconds until it blinks.
  2. Connect this computer/phone to the "WINIX SMART" Wi-Fi network.
  3. Run:  python3 openix_pair.py
"""

import argparse
import getpass
import os
import platform
import re
import socket
import struct
import subprocess
import sys

DEFAULT_BROKER_HOST = {broker_host!r}
DEFAULT_AUTH_URL = {auth_url!r}
DEFAULT_MQTT_PORT = {int(mqtt_port)}
DEFAULT_CA_URL = "http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem"

# ---------------------------------------------------------------------------
# Pure-Python AES-128-ECB + PKCS7 (zero external dependencies)
# ---------------------------------------------------------------------------

_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
MAGIC = b"GEN2"


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _expand_key_128(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(words[r * 4:(r + 1) * 4], []) for r in range(11)]


def _aes_encrypt_block(block, rk):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        s = [s[0],s[5],s[10],s[15],s[4],s[9],s[14],s[3],s[8],s[13],s[2],s[7],s[12],s[1],s[6],s[11]]
        if r != 10:
            ns = [0] * 16
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                ns[i] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                ns[i + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                ns[i + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                ns[i + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
            s = ns
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _aes_decrypt_block(block, rk):
    s = [block[i] ^ rk[10][i] for i in range(16)]
    for r in range(9, -1, -1):
        s = [s[0],s[13],s[10],s[7],s[4],s[1],s[14],s[11],s[8],s[5],s[2],s[15],s[12],s[9],s[6],s[3]]
        s = [_INV_SBOX[b] for b in s]
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
        if r != 0:
            ns = [0] * 16
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                ns[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                ns[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                ns[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                ns[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
            s = ns
    return bytes(s)


def aes_ecb_encrypt_pkcs7(plaintext, key):
    rk = _expand_key_128(key)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    out = bytearray()
    for i in range(0, len(padded), 16):
        out.extend(_aes_encrypt_block(padded[i:i + 16], rk))
    return bytes(out)


def aes_ecb_decrypt_pkcs7(ciphertext, key):
    if len(ciphertext) == 0 or (len(ciphertext) % 16) != 0:
        raise ValueError("Invalid AES ciphertext length")
    rk = _expand_key_128(key)
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        out.extend(_aes_decrypt_block(ciphertext[i:i + 16], rk))
    pad_len = out[-1]
    if pad_len < 1 or pad_len > 16 or any(b != pad_len for b in out[-pad_len:]):
        raise ValueError("Invalid PKCS7 padding (wrong MAC address?)")
    return bytes(out[:-pad_len])


def normalize_mac(mac_str):
    clean = mac_str.replace(":", "").replace("-", "").strip()
    if len(clean) != 12:
        raise ValueError(f"MAC must be 12 hex characters, got {{mac_str!r}}")
    bytes.fromhex(clean)
    return clean


def detect_softap_mac(host_ip):
    """Auto-detect purifier MAC address from local ARP table after TCP connect."""
    mac_re = re.compile(r"([0-9a-fA-F]{{1,2}}[:-]){{5}}[0-9a-fA-F]{{1,2}}")
    # Linux /proc/net/arp
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == host_ip and parts[3] != "00:00:00:00:00:00":
                    return ":".join(p.zfill(2) for p in parts[3].split(":"))
    except OSError:
        pass
    # macOS / Windows / BSD arp fallback
    cmds = (
        [["arp", "-a", host_ip]]
        if platform.system().lower() == "windows"
        else [["arp", "-n", host_ip], ["ip", "neigh", "show", host_ip]]
    )
    for cmd in cmds:
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=3)
            for line in out.splitlines():
                if host_ip in line:
                    m = mac_re.search(line)
                    if m:
                        raw = m.group(0).replace("-", ":")
                        return ":".join(p.zfill(2) for p in raw.split(":"))
        except Exception:
            continue
    return None


def derive_secret_key(r, m):
    return bytes([
        r[0], m[0], m[2], m[4], r[1], m[6], m[8], m[10],
        r[2], m[1], m[3], m[5], r[3], m[7], m[9], m[11],
    ])


def make_header(hi, lo):
    return MAGIC + bytes([hi, lo]) + (b"\\x00" * 10)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Purifier closed connection unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def recv_packet(sock):
    pkt_len = struct.unpack("<I", recv_exact(sock, 4))[0]
    rest = recv_exact(sock, pkt_len)
    if rest[:4] != MAGIC:
        raise ValueError("Unexpected packet from purifier")
    return rest[4:6], rest[16:]


def decrypt_response(enc_body, rkey, mac_str):
    clean = normalize_mac(mac_str)
    for cand in (clean.lower().encode("ascii"), clean.upper().encode("ascii")):
        try:
            return aes_ecb_decrypt_pkcs7(enc_body, derive_secret_key(rkey, cand)), cand
        except Exception:
            continue
    raise ValueError("Could not decrypt purifier response. Double-check the purifier MAC address.")


def parse_dp0101(plain):
    zstr = lambda b: b.split(b"\\x00", 1)[0].decode("utf-8", errors="replace").strip()
    return {{
        "model": zstr(plain[16:48]),
        "mcu_ver": zstr(plain[49:65]),
        "wifi_ver": zstr(plain[65:81]),
    }}


def parse_dp0301(plain):
    total = struct.unpack_from("<H", plain, 0)[0]
    off = 2
    aps = []
    for _ in range(total):
        if off + 4 > len(plain):
            break
        _, slen = struct.unpack_from("<HH", plain, off)
        off += 4
        ssid = plain[off:off + slen].decode("utf-8", errors="replace")
        off += slen
        bssid = plain[off:off + 6].hex(":")
        off += 6
        rssi = struct.unpack_from("<h", plain, off)[0]
        off += 2
        ch = struct.unpack_from("<H", plain, off)[0]
        off += 2
        sec = plain[off]
        off += 1
        if ssid:
            aps.append({{"ssid": ssid, "bssid": bssid, "rssi": rssi, "channel": ch, "sec": sec}})
    return aps


def main():
    ap = argparse.ArgumentParser(description="Openix Guided Winix C545 Pairer")
    ap.add_argument("--host", default="192.168.43.1")
    ap.add_argument("--port", type=int, default=47000)
    ap.add_argument("--mac", help="Purifier MAC (auto-detected if omitted)")
    ap.add_argument("--broker-host", default=DEFAULT_BROKER_HOST)
    ap.add_argument("--auth-url", default=DEFAULT_AUTH_URL)
    ap.add_argument("--mqtt-port", type=int, default=DEFAULT_MQTT_PORT)
    ap.add_argument("--region", type=int, default=1, help="1=US/TW, 2=EU")
    ap.add_argument("--ssid", help="Home 2.4 GHz Wi-Fi name (interactive picker if omitted)")
    ap.add_argument("--password", help="Home Wi-Fi password (prompted securely if omitted)")
    args = ap.parse_args()

    print("\\n=== Openix Guided Purifier Pairer ===")
    print(f"Target Home Assistant broker: {{args.broker_host}}:{{args.mqtt_port}}")
    print(f"Local setup endpoint:         {{args.auth_url}}\\n")

    print(f"[1/5] Connecting to purifier at {{args.host}}:{{args.port}}...")
    try:
        sock = socket.create_connection((args.host, args.port), timeout=12.0)
    except OSError as err:
        print(f"\\n[ERROR] Could not reach purifier at {{args.host}}:{{args.port}} ({{err}}).")
        print("  -> Make sure your computer/phone is joined to the 'WINIX SMART' Wi-Fi network.")
        print("  -> On mobile devices, temporarily turn off mobile data if it redirects traffic.")
        return 1

    try:
        mac = args.mac or detect_softap_mac(args.host)
        if mac:
            print(f"[2/5] Detected purifier MAC: {{mac}}")
        else:
            print("[2/5] Could not auto-detect MAC from ARP table.")
            mac = input("      Enter the purifier MAC (e.g. 84:72:07:xx:xx:xx): ").strip()

        rkey = os.urandom(4)
        hdr1 = make_header(0x00, 0x01)
        body1 = b"\\x01" + rkey
        sock.sendall(struct.pack("<I", len(hdr1) + len(body1)) + hdr1 + body1)
        _, enc1 = recv_packet(sock)
        plain1, mac_ascii = decrypt_response(enc1, rkey, mac)
        info = parse_dp0101(plain1)
        print(f"      Handshake OK -> Model={{info['model'] or 'C545'}} WiFi={{info['wifi_ver']}} MCU={{info['mcu_ver']}}")

        print("[3/5] Sending Home Assistant local endpoints (DP0200)...")
        hdr2 = make_header(0x00, 0x02)
        body2 = bytearray(struct.pack("<H", 4))
        for u in (DEFAULT_CA_URL, "", args.auth_url, args.broker_host):
            ub = u.encode("utf-8")
            body2.extend(struct.pack("<H", len(ub)) + ub)
        body2.extend(struct.pack("<H", args.mqtt_port))
        body2.append(args.region & 0xFF)
        skey = derive_secret_key(rkey, mac_ascii)
        sock.sendall(struct.pack("<I", len(hdr2) + len(body2)) + hdr2 + aes_ecb_encrypt_pkcs7(bytes(body2), skey))
        _, enc2 = recv_packet(sock)
        plain2, _ = decrypt_response(enc2, rkey, mac_ascii.decode())
        if not plain2 or plain2[0] != 0:
            print(f"[ERROR] Purifier rejected local endpoint configuration (code={{plain2.hex()}}).")
            return 1
        print("      Local endpoints accepted.")

        print("[4/5] Scanning nearby 2.4 GHz Wi-Fi networks...")
        hdr3 = make_header(0x00, 0x03)
        sock.sendall(struct.pack("<I", len(hdr3)) + hdr3)
        _, enc3 = recv_packet(sock)
        plain3, _ = decrypt_response(enc3, rkey, mac_ascii.decode())
        aps = sorted(parse_dp0301(plain3), key=lambda x: x["rssi"], reverse=True)
        # Keep strongest AP per SSID for clean menu
        unique = []
        seen = set()
        for ap_item in aps:
            if ap_item["ssid"] not in seen:
                seen.add(ap_item["ssid"])
                unique.append(ap_item)

        chosen = None
        if args.ssid:
            chosen = next((a for a in unique if a["ssid"] == args.ssid), None)
            if not chosen:
                print(f"[ERROR] Wi-Fi network {{args.ssid!r}} not found in 2.4 GHz scan.")
                print("        Available networks:", ", ".join(a["ssid"] for a in unique[:10]))
                return 1
        else:
            if not unique:
                print("[ERROR] Purifier found no 2.4 GHz Wi-Fi networks nearby.")
                return 1
            print("\\n      Select your home 2.4 GHz Wi-Fi network:")
            shown = unique[:15]
            for idx, item in enumerate(shown, 1):
                print(f"        {{idx:2d}}) {{item['ssid']}}  (ch {{item['channel']}}, {{item['rssi']}} dBm)")
            while True:
                raw_pick = input(f"\\n      Enter number (1-{{len(shown)}}): ").strip()
                if raw_pick.isdigit() and 1 <= int(raw_pick) <= len(shown):
                    chosen = shown[int(raw_pick) - 1]
                    break
                print(f"      Please enter a number between 1 and {{len(shown)}}.")

        password = args.password
        if password is None:
            password = getpass.getpass(f"      Wi-Fi password for {{chosen['ssid']!r}}: ")

        print(f"[5/5] Sending Wi-Fi credentials for {{chosen['ssid']!r}}...")
        hdr4 = make_header(0x00, 0x04)
        sb = chosen["ssid"].encode("utf-8")
        pb = password.encode("utf-8")
        body4 = struct.pack("<H", len(sb)) + sb + struct.pack("<H", len(pb)) + pb + bytes.fromhex(normalize_mac(chosen["bssid"]))
        sock.sendall(struct.pack("<I", len(hdr4) + len(body4)) + hdr4 + aes_ecb_encrypt_pkcs7(body4, skey))
        _, enc4 = recv_packet(sock)
        plain4, _ = decrypt_response(enc4, rkey, mac_ascii.decode())
        if not plain4 or plain4[0] != 0:
            print("[ERROR] Purifier rejected Wi-Fi credentials.")
            return 1

        print("\\n[SUCCESS] Credentials sent!")
        print("  -> Reconnect this computer/phone to your home Wi-Fi.")
        print("  -> Within ~20-35 seconds, your purifier's Wi-Fi light will turn solid")
        print("     and it will appear automatically in Home Assistant!\\n")
        return 0
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
'''


def render_pair_ps1(
    *,
    broker_host: str,
    auth_url: str,
    mqtt_port: int,
) -> str:
    """Generate a zero-install Windows PowerShell SoftAP pairer using built-in .NET AES & TCP."""
    safe_host = broker_host.replace("'", "''")
    safe_auth = auth_url.replace("'", "''")
    return f'''# Openix Guided Winix C545 Pairer for Windows (zero installs — built-in PowerShell/.NET)
# Steps:
#   1. Hold the Wi-Fi button on your Winix C545 for 3 seconds until it blinks.
#   2. Connect this Windows PC to the "WINIX SMART" Wi-Fi network.
#   3. Run:  powershell -ExecutionPolicy Bypass -File .\\openix_pair.ps1

param(
    [string]$SoftApHost = "192.168.43.1",
    [int]$SoftApPort = 47000,
    [string]$Mac = "",
    [string]$BrokerHost = '{safe_host}',
    [string]$AuthUrl = '{safe_auth}',
    [int]$MqttPort = {int(mqtt_port)},
    [int]$Region = 1,
    [string]$Ssid = "",
    [string]$Password = ""
)

$ErrorActionPreference = "Stop"
$DefaultCaUrl = "http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem"
$Magic = [System.Text.Encoding]::ASCII.GetBytes("GEN2")

function Normalize-Mac([string]$m) {{
    $clean = ($m -replace "[:\\-\\s]", "").Trim()
    if ($clean.Length -ne 12 -or $clean -notmatch "^[0-9a-fA-F]{{12}}$") {{
        throw "MAC must be 12 hex characters (got '$m')"
    }}
    return $clean
}}

function Detect-SoftApMac([string]$ip) {{
    try {{
        $lines = & arp -a $ip 2>$null
        foreach ($line in $lines) {{
            if ($line -match "([0-9a-fA-F]{{2}}[-:]{{1}}){{5}}[0-9a-fA-F]{{2}}") {{
                return ($Matches[0] -replace "-", ":")
            }}
        }}
    }} catch {{}}
    return ""
}}

function Derive-SecretKey([byte[]]$r, [byte[]]$m) {{
    return [byte[]]@(
        $r[0], $m[0], $m[2], $m[4],
        $r[1], $m[6], $m[8], $m[10],
        $r[2], $m[1], $m[3], $m[5],
        $r[3], $m[7], $m[9], $m[11]
    )
}}

function Invoke-AesEcb([byte[]]$data, [byte[]]$key, [bool]$encrypt) {{
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.KeySize = 128
    $aes.Key = $key
    try {{
        $tx = if ($encrypt) {{ $aes.CreateEncryptor() }} else {{ $aes.CreateDecryptor() }}
        try {{ return $tx.TransformFinalBlock($data, 0, $data.Length) }}
        finally {{ $tx.Dispose() }}
    }} finally {{
        $aes.Dispose()
    }}
}}

function Make-Header([byte]$hi, [byte]$lo) {{
    $hdr = New-Object byte[] 16
    [Array]::Copy($Magic, 0, $hdr, 0, 4)
    $hdr[4] = $hi
    $hdr[5] = $lo
    return $hdr
}}

function Read-Exact($stream, [int]$n) {{
    $buf = New-Object byte[] $n
    $off = 0
    while ($off -lt $n) {{
        $read = $stream.Read($buf, $off, $n - $off)
        if ($read -le 0) {{ throw "Purifier closed connection unexpectedly." }}
        $off += $read
    }}
    return $buf
}}

function Recv-Packet($stream) {{
    $lenBytes = Read-Exact $stream 4
    $pktLen = [BitConverter]::ToUInt32($lenBytes, 0)
    $rest = Read-Exact $stream $pktLen
    if ([System.Text.Encoding]::ASCII.GetString($rest, 0, 4) -ne "GEN2") {{
        throw "Unexpected packet magic from purifier."
    }}
    $encLen = $rest.Length - 16
    $enc = New-Object byte[] $encLen
    [Array]::Copy($rest, 16, $enc, 0, $encLen)
    return ,$enc
}}

function Decrypt-Response([byte[]]$enc, [byte[]]$rkey, [string]$macStr) {{
    $clean = Normalize-Mac $macStr
    foreach ($cand in @($clean.ToLower(), $clean.ToUpper())) {{
        $macBytes = [System.Text.Encoding]::ASCII.GetBytes($cand)
        $skey = Derive-SecretKey $rkey $macBytes
        try {{
            $plain = Invoke-AesEcb $enc $skey $false
            return @{{ Plain = $plain; MacBytes = $macBytes; Key = $skey }}
        }} catch {{}}
    }}
    throw "Could not decrypt purifier response. Double-check the purifier MAC address."
}}

function Pack-U16([int]$v) {{ return [BitConverter]::GetBytes([uint16]$v) }}
function Pack-U32([int]$v) {{ return [BitConverter]::GetBytes([uint32]$v) }}

Write-Host "`n=== Openix Guided Purifier Pairer (Windows) ===" -ForegroundColor Cyan
Write-Host "Target Home Assistant broker: $BrokerHost`:$MqttPort"
Write-Host "Local setup endpoint:         $AuthUrl`n"

Write-Host "[1/5] Connecting to purifier at $SoftApHost`:$SoftApPort..."
$client = New-Object System.Net.Sockets.TcpClient
try {{
    $ar = $client.BeginConnect($SoftApHost, $SoftApPort, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne(12000, $false)) {{
        throw "Timed out connecting to $SoftApHost`:$SoftApPort."
    }}
    $client.EndConnect($ar)
}} catch {{
    Write-Host "`n[ERROR] Could not reach purifier at $SoftApHost`:$SoftApPort ($($_.Exception.Message))." -ForegroundColor Red
    Write-Host "  -> Make sure this Windows PC is connected to the 'WINIX SMART' Wi-Fi network."
    exit 1
}}

try {{
    $stream = $client.GetStream()
    $stream.ReadTimeout = 15000
    $stream.WriteTimeout = 15000

    if (-not $Mac) {{ $Mac = Detect-SoftApMac $SoftApHost }}
    if ($Mac) {{
        Write-Host "[2/5] Detected purifier MAC: $Mac"
    }} else {{
        $Mac = (Read-Host "[2/5] Enter the purifier MAC (e.g. 84:72:07:xx:xx:xx)").Trim()
    }}

    $rkey = New-Object byte[] 4
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rkey)

    # DP0100 -> DP0101
    $hdr1 = Make-Header 0 1
    $body1 = [byte[]]@(1) + $rkey
    $pkt1 = (Pack-U32 ($hdr1.Length + $body1.Length)) + $hdr1 + $body1
    $stream.Write($pkt1, 0, $pkt1.Length)
    $enc1 = Recv-Packet $stream
    $res1 = Decrypt-Response $enc1 $rkey $Mac
    $skey = $res1.Key
    $model = ([System.Text.Encoding]::UTF8.GetString($res1.Plain, 16, 32).Split([char]0)[0]).Trim()
    $wifiVer = ([System.Text.Encoding]::UTF8.GetString($res1.Plain, 65, 16).Split([char]0)[0]).Trim()
    Write-Host "      Handshake OK -> Model=$(if ($model) {{$model}} else {{'C545'}}) WiFi=$wifiVer"

    # DP0200 -> DP0201
    Write-Host "[3/5] Sending Home Assistant local endpoints (DP0200)..."
    $hdr2 = Make-Header 0 2
    $ms2 = New-Object System.IO.MemoryStream
    $b2 = Pack-U16 4; $ms2.Write($b2, 0, 2)
    foreach ($u in @($DefaultCaUrl, "", $AuthUrl, $BrokerHost)) {{
        $ub = [System.Text.Encoding]::UTF8.GetBytes($u)
        $ul = Pack-U16 $ub.Length
        $ms2.Write($ul, 0, 2)
        if ($ub.Length -gt 0) {{ $ms2.Write($ub, 0, $ub.Length) }}
    }}
    $mp = Pack-U16 $MqttPort; $ms2.Write($mp, 0, 2)
    $ms2.WriteByte([byte]($Region -band 0xFF))
    $plain2Tx = $ms2.ToArray()
    $enc2Tx = Invoke-AesEcb $plain2Tx $skey $true
    $pkt2 = (Pack-U32 ($hdr2.Length + $plain2Tx.Length)) + $hdr2 + $enc2Tx
    $stream.Write($pkt2, 0, $pkt2.Length)
    $enc2Rx = Recv-Packet $stream
    $plain2Rx = (Decrypt-Response $enc2Rx $rkey $Mac).Plain
    if ($plain2Rx.Length -lt 1 -or $plain2Rx[0] -ne 0) {{
        throw "Purifier rejected local endpoint configuration."
    }}
    Write-Host "      Local endpoints accepted."

    # DP0300 -> DP0301
    Write-Host "[4/5] Scanning nearby 2.4 GHz Wi-Fi networks..."
    $hdr3 = Make-Header 0 3
    $pkt3 = (Pack-U32 $hdr3.Length) + $hdr3
    $stream.Write($pkt3, 0, $pkt3.Length)
    $enc3Rx = Recv-Packet $stream
    $plain3 = (Decrypt-Response $enc3Rx $rkey $Mac).Plain
    $total = [BitConverter]::ToUInt16($plain3, 0)
    $off = 2
    $aps = @()
    for ($i = 0; $i -lt $total; $i++) {{
        if ($off + 4 -gt $plain3.Length) {{ break }}
        $slen = [BitConverter]::ToUInt16($plain3, $off + 2)
        $off += 4
        $apSsid = [System.Text.Encoding]::UTF8.GetString($plain3, $off, $slen)
        $off += $slen
        $bssidBytes = New-Object byte[] 6
        [Array]::Copy($plain3, $off, $bssidBytes, 0, 6)
        $off += 6
        $rssi = [BitConverter]::ToInt16($plain3, $off); $off += 2
        $ch = [BitConverter]::ToUInt16($plain3, $off); $off += 2
        $off += 1
        if ($apSsid) {{
            $aps += [PSCustomObject]@{{ Ssid = $apSsid; BssidBytes = $bssidBytes; Rssi = $rssi; Channel = $ch }}
        }}
    }}
    $unique = @()
    $seen = @{{}}
    foreach ($ap in ($aps | Sort-Object -Property Rssi -Descending)) {{
        if (-not $seen.ContainsKey($ap.Ssid)) {{
            $seen[$ap.Ssid] = $true
            $unique += $ap
        }}
    }}

    $chosen = $null
    if ($Ssid) {{
        $chosen = $unique | Where-Object {{ $_.Ssid -eq $Ssid }} | Select-Object -First 1
        if (-not $chosen) {{ throw "Wi-Fi network '$Ssid' not found in 2.4 GHz scan." }}
    }} else {{
        if ($unique.Count -eq 0) {{ throw "Purifier found no 2.4 GHz Wi-Fi networks." }}
        $shown = $unique | Select-Object -First 15
        Write-Host "`n      Select your home 2.4 GHz Wi-Fi network:"
        for ($idx = 0; $idx -lt $shown.Count; $idx++) {{
            $it = $shown[$idx]
            Write-Host ("        {{0,2}}) {{1}}  (ch {{2}}, {{3}} dBm)" -f ($idx + 1), $it.Ssid, $it.Channel, $it.Rssi)
        }}
        while (-not $chosen) {{
            $rawPick = (Read-Host "`n      Enter number (1-$($shown.Count))").Trim()
            $num = 0
            if ([int]::TryParse($rawPick, [ref]$num) -and $num -ge 1 -and $num -le $shown.Count) {{
                $chosen = $shown[$num - 1]
            }} else {{
                Write-Host "      Please enter a number between 1 and $($shown.Count)."
            }}
        }}
    }}

    if (-not $Password) {{
        $sec = Read-Host "      Wi-Fi password for '$($chosen.Ssid)'" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try {{ $Password = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }}
        finally {{ [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }}
    }}

    # DP0400 -> DP0401
    Write-Host "[5/5] Sending Wi-Fi credentials for '$($chosen.Ssid)'..."
    $hdr4 = Make-Header 0 4
    $sb = [System.Text.Encoding]::UTF8.GetBytes($chosen.Ssid)
    $pb = [System.Text.Encoding]::UTF8.GetBytes($Password)
    $plain4Tx = (Pack-U16 $sb.Length) + $sb + (Pack-U16 $pb.Length) + $pb + $chosen.BssidBytes
    $enc4Tx = Invoke-AesEcb $plain4Tx $skey $true
    $pkt4 = (Pack-U32 ($hdr4.Length + $plain4Tx.Length)) + $hdr4 + $enc4Tx
    $stream.Write($pkt4, 0, $pkt4.Length)
    $enc4Rx = Recv-Packet $stream
    $plain4Rx = (Decrypt-Response $enc4Rx $rkey $Mac).Plain
    if ($plain4Rx.Length -lt 1 -or $plain4Rx[0] -ne 0) {{
        throw "Purifier rejected Wi-Fi credentials."
    }}

    Write-Host "`n[SUCCESS] Credentials sent!" -ForegroundColor Green
    Write-Host "  -> Reconnect this PC to your home Wi-Fi."
    Write-Host "  -> Within ~20-35 seconds, your purifier's Wi-Fi light will turn solid"
    Write-Host "     and it will appear automatically in Home Assistant!`n"
}} finally {{
    $client.Close()
}}
'''


def _get_active_hub(hass: HomeAssistant) -> OpenixHub | None:
    return hass.data.get(DOMAIN, {}).get("active_hub")


class OpenixPairPs1View(HomeAssistantView):
    """Serves the zero-install Windows PowerShell pairing script."""

    url = PAIR_PS1_PATH
    name = "openix:pair_ps1"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = _get_active_hub(hass)
        if hub is None or not hub.cert_store.broker_host:
            return web.Response(
                text="# Openix hub is not configured yet.\n",
                status=503,
                content_type="text/plain",
            )
        if not hub.pairing_active:
            return web.Response(
                text="# Openix pairing window is closed. Open Settings -> Integrations -> Openix -> Configure -> Pair a New Purifier first.\n",
                status=403,
                content_type="text/plain",
            )
        script = render_pair_ps1(
            broker_host=hub.cert_store.broker_host,
            auth_url=hub.auth_url,
            mqtt_port=hub.mqtt_port,
        )
        return web.Response(
            text=script,
            content_type="text/plain",
            headers={"Content-Disposition": 'attachment; filename="openix_pair.ps1"'},
        )


class OpenixPairScriptView(HomeAssistantView):
    """Serves the pre-configured zero-dependency Python 3 pairing script."""

    url = PAIR_SCRIPT_PATH
    name = "openix:pair_script"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = _get_active_hub(hass)
        if hub is None or not hub.cert_store.broker_host:
            return web.Response(
                text="# Openix hub is not configured yet.\n",
                status=503,
                content_type="text/plain",
            )
        if not hub.pairing_active:
            return web.Response(
                text="# Openix pairing window is closed. Open Settings -> Integrations -> Openix -> Configure -> Pair a New Purifier first.\n",
                status=403,
                content_type="text/plain",
            )
        script = render_pair_script(
            broker_host=hub.cert_store.broker_host,
            auth_url=hub.auth_url,
            mqtt_port=hub.mqtt_port,
        )
        return web.Response(
            text=script,
            content_type="text/x-python",
            headers={"Content-Disposition": 'attachment; filename="openix_pair.py"'},
        )


class OpenixPairStatusView(HomeAssistantView):
    """Returns live non-secret pairing status and timeline for the guided web wizard."""

    url = PAIR_STATUS_PATH
    name = "openix:pair_status"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = _get_active_hub(hass)
        if hub is None:
            return web.json_response({"active": False, "error": "Openix hub not running"}, status=503)
        if not hub.pairing_active:
            return web.json_response({"active": False, "remaining_s": 0, "events": [], "connected_count": len(hub.devices)})
        snap = hub.get_pairing_snapshot()
        return web.json_response(
            {
                "active": snap["active"],
                "remaining_s": snap["remaining_s"],
                "newly_paired_count": len(snap["newly_paired"]),
                "connected_count": len(snap["connected_devices"]),
                "events": [
                    {"time": e["time"], "level": e["level"], "message": e["message"]}
                    for e in snap["events"]
                ],
            }
        )


class OpenixPairPageView(HomeAssistantView):
    """Clean, mobile-friendly guided pairing page with live status updates."""

    url = PAIR_PAGE_PATH
    name = "openix:pair_page"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = _get_active_hub(hass)
        if hub is None:
            return web.Response(text="Openix integration is not running.", status=503)
        if not hub.pairing_active:
            return web.Response(
                text="Openix pairing window is closed. In Home Assistant, go to Settings -> Devices & Services -> Openix -> Configure -> Pair a New Purifier to open a temporary pairing window.",
                status=403,
                content_type="text/plain",
            )

        ha_port = getattr(hub.hass.http, "server_port", 8123) or 8123
        port_suffix = "" if ha_port == 80 else f":{ha_port}"
        ha_base = (hub.hass.config.internal_url or f"http://homeassistant.local{port_suffix}").rstrip("/")
        py_url = f"{ha_base}{PAIR_SCRIPT_PATH}"
        ps1_url = f"{ha_base}{PAIR_PS1_PATH}"
        broker_host = html.escape(hub.cert_store.broker_host or "(not configured)")
        mqtt_port = hub.mqtt_port
        auth_url = html.escape(hub.auth_url)

        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Openix — Guided Purifier Pairing</title>
<style>
  :root {{
    --bg: #0f1419; --card: #171e26; --border: rgba(255,255,255,0.09);
    --text: #eef2f6; --muted: #8b9bb0; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px 16px; }}
  .wrap {{ max-width: 720px; margin: 0 auto; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 20px; margin-bottom: 16px; }}
  .notice {{ background: rgba(56,189,248,0.10); border: 1px solid rgba(56,189,248,0.28); border-radius: 12px; padding: 12px 14px; font-size: 13.5px; margin-top: 12px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; }}
  h2 {{ margin: 0 0 8px; font-size: 16px; }}
  .sub {{ color: var(--muted); font-size: 14px; margin: 0 0 14px; }}
  .pill {{ display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; }}
  .pill.active {{ background: rgba(34,197,94,0.16); color: var(--ok); }}
  .pill.idle {{ background: rgba(245,158,11,0.16); color: var(--warn); }}
  .dot {{ width: 8px; height: 8px; border-radius: 50%; background: currentColor; }}
  ol {{ padding-left: 20px; margin: 12px 0; }}
  li {{ margin-bottom: 10px; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }}
  pre {{ background: #0b1015; border: 1px solid var(--border); border-radius: 10px; padding: 12px; overflow-x: auto; margin: 6px 0 12px; }}
  .log {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px;
         background: #0b1015; border: 1px solid var(--border); border-radius: 10px; padding: 12px;
         max-height: 240px; overflow-y: auto; }}
  .log-row {{ margin: 4px 0; }}
  .log-error {{ color: var(--err); }}
  .log-warning {{ color: var(--warn); }}
  .log-info {{ color: #cbd5e1; }}
  .meta {{ color: var(--muted); font-size: 12px; margin-top: 8px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Openix — Pair a Winix C545</h1>
    <p class="sub">100% local setup. Zero Winix app, zero Winix account, zero cloud.</p>
    <div id="status-pill" class="pill idle"><span class="dot"></span><span id="status-text">Checking pairing window...</span></div>
    <div class="notice"><strong>Using a phone?</strong> Keep this page open to watch live progress, and run the 1-line command below on any <strong>Mac, Windows, or Linux computer with Wi-Fi</strong> (nothing to install). Phone browsers cannot open raw TCP connections to the purifier's setup hotspot.</div>
    <p class="meta">Broker: <code>{broker_host}:{mqtt_port}</code> &middot; Auth: <code>{auth_url}</code></p>
  </div>

  <div class="card">
    <h2>1. Save the helper while on your home Wi-Fi (nothing to install)</h2>
    <strong>Mac / Linux (Terminal):</strong>
    <pre>curl -fsSL {html.escape(py_url)} -o openix_pair.py</pre>
    <strong>Windows (PowerShell — no Python needed):</strong>
    <pre>irm {html.escape(ps1_url)} -OutFile openix_pair.ps1</pre>

    <h2>2. Connect your computer to the purifier &amp; run it</h2>
    <ol>
      <li>Hold the <strong>Wi-Fi</strong> button on your Winix C545 for <strong>3 seconds</strong> until the light blinks.</li>
      <li>Join the <code>WINIX SMART</code> Wi-Fi network on your computer.</li>
      <li>Run the helper and pick your 2.4 GHz home Wi-Fi from the numbered list:
        <pre># Mac / Linux:
python3 openix_pair.py

# Windows PowerShell:
powershell -ExecutionPolicy Bypass -File .\\openix_pair.ps1</pre>
      </li>
      <li>Reconnect your computer to home Wi-Fi — your purifier will turn solid and appear in Home Assistant automatically within ~30 seconds!</li>
    </ol>
  </div>

  <div class="card">
    <strong>Live Pairing Log</strong>
    <div id="log" class="log" style="margin-top:10px;">Waiting for events...</div>
    <div id="devices" class="meta"></div>
  </div>
</div>
<script>
async function poll() {{
  try {{
    const r = await fetch("{PAIR_STATUS_PATH}", {{ cache: "no-store" }});
    const d = await r.json();
    const pill = document.getElementById("status-pill");
    const txt = document.getElementById("status-text");
    if (d.active) {{
      pill.className = "pill active";
      txt.textContent = `Pairing window open (${{d.remaining_s}}s left)`;
    }} else {{
      pill.className = "pill idle";
      txt.textContent = "Pairing window closed — open Openix -> Configure -> Pair a New Purifier in HA";
    }}
    const log = document.getElementById("log");
    if (d.events && d.events.length) {{
      log.textContent = "";
      for (const e of d.events) {{
        const row = document.createElement("div");
        row.className = "log-row log-" + (e.level === "error" || e.level === "warning" ? e.level : "info");
        row.textContent = `[${{e.time}}] ${{e.message}}`;
        log.appendChild(row);
      }}
      log.scrollTop = log.scrollHeight;
    }}
    const devs = document.getElementById("devices");
    if (typeof d.connected_count === "number") {{
      devs.textContent = `Connected purifiers: ${{d.connected_count}}`;
    }}
  }} catch (e) {{}}
}}
poll();
setInterval(poll, 2000);
</script>
</body>
</html>"""
        return web.Response(text=page, content_type="text/html")
