"""Standalone Phase 0 Live Voice Call Spike for muse-warden (Option 1: Browser-Direct WebRTC).

This script does NOT modify muse-warden core tables, routes, or vendor/muse-cli.
It runs locally on 127.0.0.1 to validate:
  1. Hatch Noise-XX Gateway voice signaling (app_id=hatch-web + x-app-id: hatch-web)
  2. Ephemeral side-chat isolation via thread_id (session.start -> JOIN -> end_call -> session.delete)
  3. Browser JSEP Offer/Answer SDP compatibility + ICE-TCP/DTLS-SRTP two-way audio with Cosmos
  4. Whether Cosmos media survives closing the signaling Noise WS immediately after JOIN

Usage:
  uv run python scripts/voice_spike.py --selftest
  uv run python scripts/voice_spike.py --list-accounts
  uv run python scripts/voice_spike.py --account acc-01 --port 8765
  uv run python scripts/voice_spike.py --cookie-env MUSE_TEST_COOKIE --port 8765
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import base64
import datetime as dt
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from curl_cffi import CurlECode, CurlOpt, requests as rq
from curl_cffi.requests import WebSocket
from curl_cffi.requests.exceptions import CurlError
from curl_cffi.requests.websockets import WebSocketTimeout
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from noise.connection import Keypair, NoiseConnection
from pydantic import BaseModel, Field
import uvicorn

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from muse_cli.gateway import (  # noqa: E402
    DEFAULT_TIMEOUT,
    GATEWAY_HOST,
    ROUTES,
    SERVICE_IDS,
    ApplicationRequest,
    Gateway,
    GatewayError,
    ServiceFrame,
    media_path,
)

try:
    from muse_cli.cli import fmt_event as _muse_fmt_event  # noqa: E402
except Exception:  # pragma: no cover
    _muse_fmt_event = None
from muse_warden.cookies import parse_cookies  # noqa: E402
from muse_warden.crypto import SecretBox, sanitize_error  # noqa: E402
from muse_warden.muse_client import (  # noqa: E402
    GatewayTimeoutError,
    GatewayUpgradeAuthError,
    GatewayWakeNeededError,
    MuseClient,
    TransientGatewayError,
)

HATCH_APP_ID = "hatch-web"
VOICE_APP_ID_METHODS = frozenset(
    {
        "voice.calls.media_endpoint",
        "voice.calls.join",
        "voice.end_call",
    }
)
COSMOS_OPUS_PT = 111
HATCH_USE_CASE = 26
META_AI_CALLEE = "156025504001094"
MAX_OFFER_SDP_BYTES = 32 * 1024
MAX_JOIN_REPLY_BYTES = 32 * 1024

# Thrift Compact type IDs
(
    _STOP,
    _TRUE,
    _FALSE,
    _BYTE,
    _I16,
    _I32,
    _I64,
    _DOUBLE,
    _BINARY,
    _LIST,
    _SET,
    _MAP,
    _STRUCT,
) = range(13)

# Header struct
H_CLIENT_SESSION_ID, H_SERVER_INFO_DATA, H_TRANSACTION_ID, H_STATUS = 1, 2, 3, 4
# Body struct
B_JOIN_REQUEST, B_JOIN_RESPONSE = 1, 2
# JOIN request fields
J_CLIENT_UFRAG, J_SERVER_UFRAG, J_SECRETS, J_CLIENT_DTLS_FINGERPRINT = 1, 2, 3, 4
J_SERVER_PUBLIC_KEY, J_EDGERAY_VIP, J_APP_MESSAGES, J_CLIENT_DTLS_MODE = 5, 6, 7, 8
J_AUDIO_TRACK_TYPE, J_VIDEO_TRACK_TYPE, J_VIP_TYPE, J_ENABLE_DTLS_IN_STUN = 11, 12, 13, 14
J_AI_SESSION_CALLING_PARAMS, J_USE_CASE = 16, 17
J_CLIENT_AUDIO_SSRC = 20
S_CLIENT_ICE_PWD, S_SERVER_ICE_PWD, S_SERVER_PRIVATE_KEY = 2, 3, 4
# JOIN response fields
R_SERVER_UFRAG, R_VIP_IP4, R_VIP_IP6, R_ACCEPTED_CLIENT_AUDIO_SSRC = 1, 2, 3, 5

DTLS_ACTIVE, DTLS_PASSIVE = 1, 2
TRACK_UNKNOWN, TRACK_GENAI_AUDIO = 0, 1
VIP_TYPES = {
    "UNKNOWN": 0,
    "META_AI_AT_GEDGE": 1,
    "META_AI": 2,
    "WAVEFORM": 3,
    "SG": 4,
    "SG_AT_GEDGE": 5,
    "KEPLER": 6,
    "MNEMO": 7,
    "HATCH": 8,
}


class SpikeProtocolError(RuntimeError):
    """Protocol/SDP validation error for Phase 0 spike."""


# ---------------------------------------------------------------------------
# Compact Thrift Encoder / Decoder
# ---------------------------------------------------------------------------


class _CompactWriter:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.last = 0
        self.stack: list[int] = []

    def varint(self, n: int) -> None:
        while n > 0x7F:
            self.buf.append((n & 0x7F) | 0x80)
            n >>= 7
        self.buf.append(n)

    def i32(self, v: int) -> None:
        self.varint(((v << 1) ^ (v >> 31)) & 0xFFFFFFFF)

    def i64(self, v: int) -> None:
        self.varint(((v << 1) ^ (v >> 63)) & 0xFFFFFFFFFFFFFFFF)

    def binary(self, b: bytes) -> None:
        self.varint(len(b))
        self.buf += b

    def string(self, s: str) -> None:
        self.binary(s.encode("utf-8"))

    def struct_begin(self) -> None:
        self.stack.append(self.last)
        self.last = 0

    def struct_end(self) -> None:
        self.last = self.stack.pop()

    def field(self, fid: int, ftype: int) -> None:
        delta = fid - self.last
        if 0 < delta <= 15:
            self.buf.append((delta << 4) | ftype)
        else:
            self.buf.append(ftype)
            self.i32(fid)
        self.last = fid

    def list_begin(self, count: int, elem_type: int) -> None:
        if count < 15:
            self.buf.append((count << 4) | elem_type)
        else:
            self.buf.append(0xF0 | elem_type)
            self.varint(count)

    def stop(self) -> None:
        self.buf.append(_STOP)


class _CompactReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.last = 0
        self.stack: list[int] = []

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise SpikeProtocolError("Truncated Thrift JOIN reply")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def varint(self) -> int:
        n = 0
        shift = 0
        while shift < 64:
            b = self.byte()
            n |= (b & 0x7F) << shift
            if not (b & 0x80):
                return n
            shift += 7
        raise SpikeProtocolError("Thrift varint overflow")

    def zigzag(self) -> int:
        n = self.varint()
        return (n >> 1) ^ -(n & 1)

    def binary(self) -> bytes:
        n = self.varint()
        if n < 0 or self.pos + n > len(self.data):
            raise SpikeProtocolError("Truncated Thrift binary field")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def string(self) -> str:
        return self.binary().decode("utf-8", "replace")

    def struct_begin(self) -> None:
        self.stack.append(self.last)
        self.last = 0

    def struct_end(self) -> None:
        self.last = self.stack.pop()

    def field(self) -> tuple[int, int] | None:
        b = self.byte()
        if b == _STOP:
            return None
        ftype = b & 0x0F
        delta = b >> 4
        fid = (self.last + delta) if delta else self.zigzag()
        self.last = fid
        return fid, ftype

    def skip(self, ftype: int) -> None:
        if ftype in (_TRUE, _FALSE):
            return
        if ftype == _BYTE:
            self.byte()
        elif ftype in (_I16, _I32, _I64):
            self.varint()
        elif ftype == _DOUBLE:
            if self.pos + 8 > len(self.data):
                raise SpikeProtocolError("Truncated Thrift double")
            self.pos += 8
        elif ftype == _BINARY:
            self.binary()
        elif ftype in (_LIST, _SET):
            b = self.byte()
            n = b >> 4
            if n == 15:
                n = self.varint()
            elem = b & 0x0F
            for _ in range(n):
                self.skip(elem)
        elif ftype == _MAP:
            n = self.varint()
            if n:
                kinds = self.byte()
                for _ in range(n):
                    self.skip(kinds >> 4)
                    self.skip(kinds & 0x0F)
        elif ftype == _STRUCT:
            self.struct_begin()
            while True:
                f = self.field()
                if f is None:
                    break
                self.skip(f[1])
            self.struct_end()
        else:
            raise SpikeProtocolError(f"Unsupported Thrift type {ftype}")


def encode_calling_params(thread_id: str | None = None) -> bytes:
    """Encode AI_SESSION_CALLING_PARAMS (field 16) matching muse-cli + muse-gadget-sdk."""
    w = _CompactWriter()
    w.field(1, _I32)
    w.i32(HATCH_USE_CASE)
    w.field(2, _BINARY)
    w.string(META_AI_CALLEE)
    w.field(3, _BINARY)
    w.string("ecto_voice_ai")
    if thread_id:
        w.field(4, _BINARY)
        w.string(thread_id)
    w.stop()
    return bytes(w.buf)


def encode_join_payload(client_session_id: str, transaction_id: int, join: dict[str, Any]) -> str:
    """Encode concatenated Thrift Compact Header + JOIN_REQUEST body as base64."""
    hw = _CompactWriter()
    hw.struct_begin()
    hw.field(H_CLIENT_SESSION_ID, _BINARY)
    hw.string(client_session_id)
    hw.field(H_TRANSACTION_ID, _I32)
    hw.i32(transaction_id)
    hw.stop()
    hw.struct_end()

    bw = _CompactWriter()
    bw.struct_begin()
    bw.field(B_JOIN_REQUEST, _STRUCT)
    bw.struct_begin()
    bw.field(J_CLIENT_UFRAG, _BINARY)
    bw.string(join["client_ufrag"])
    bw.field(J_SERVER_UFRAG, _BINARY)
    bw.string(join["server_ufrag"])
    bw.field(J_SECRETS, _STRUCT)
    bw.struct_begin()
    bw.field(S_CLIENT_ICE_PWD, _BINARY)
    bw.string(join["client_ice_pwd"])
    bw.field(S_SERVER_ICE_PWD, _BINARY)
    bw.string(join["server_ice_pwd"])
    bw.field(S_SERVER_PRIVATE_KEY, _BINARY)
    bw.string(join["server_private_key"])
    bw.stop()
    bw.struct_end()
    bw.field(J_CLIENT_DTLS_FINGERPRINT, _BINARY)
    bw.string(join["client_dtls_fingerprint"])
    bw.field(J_SERVER_PUBLIC_KEY, _BINARY)
    bw.string(join["server_public_key"])
    bw.field(J_EDGERAY_VIP, _BINARY)
    bw.string(join["edgeray_vip"])

    messages = join.get("app_messages") or {}
    if messages:
        bw.field(J_APP_MESSAGES, _LIST)
        bw.list_begin(len(messages), _STRUCT)
        for topic, payload in messages.items():
            bw.struct_begin()
            bw.field(1, _BINARY)
            bw.string(topic)
            bw.field(2, _BINARY)
            bw.string(json.dumps(payload, separators=(",", ":")))
            bw.stop()
            bw.struct_end()

    bw.field(J_CLIENT_DTLS_MODE, _I32)
    bw.i32(DTLS_ACTIVE if join.get("client_dtls_mode") == "ACTIVE" else DTLS_PASSIVE)
    bw.field(J_AUDIO_TRACK_TYPE, _I32)
    bw.i32(TRACK_GENAI_AUDIO)
    bw.field(J_VIDEO_TRACK_TYPE, _I32)
    bw.i32(TRACK_UNKNOWN)
    if join.get("vip_type") in VIP_TYPES:
        bw.field(J_VIP_TYPE, _I32)
        bw.i32(VIP_TYPES[join["vip_type"]])
    bw.field(J_ENABLE_DTLS_IN_STUN, _TRUE if join.get("enable_dtls_in_stun") else _FALSE)
    if join.get("ai_session_calling_params"):
        bw.field(J_AI_SESSION_CALLING_PARAMS, _BINARY)
        bw.binary(join["ai_session_calling_params"])
    if join.get("use_case") is not None:
        bw.field(J_USE_CASE, _I32)
        bw.i32(int(join["use_case"]))
    if join.get("client_audio_ssrc"):
        bw.field(J_CLIENT_AUDIO_SSRC, _I64)
        bw.i64(int(join["client_audio_ssrc"]))
    bw.stop()
    bw.struct_end()
    bw.stop()
    bw.struct_end()

    return base64.b64encode(bytes(hw.buf) + bytes(bw.buf)).decode("ascii")


def parse_join_reply(raw_b64: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode Thrift Compact JOIN reply header + response, enforcing status == 200 if present."""
    try:
        data = base64.b64decode(raw_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise SpikeProtocolError("Invalid base64 in JOIN reply") from exc
    if len(data) > MAX_JOIN_REPLY_BYTES:
        raise SpikeProtocolError("JOIN reply exceeds size limit")

    r = _CompactReader(data)
    header: dict[str, Any] = {
        "client_session_id": "",
        "server_info_data": None,
        "transaction_id": None,
        "status": None,
    }
    r.struct_begin()
    while True:
        f = r.field()
        if f is None:
            break
        fid, ftype = f
        if fid == H_CLIENT_SESSION_ID and ftype == _BINARY:
            header["client_session_id"] = r.string()
        elif fid == H_SERVER_INFO_DATA and ftype == _BINARY:
            header["server_info_data"] = r.string()
        elif fid == H_TRANSACTION_ID and ftype in (_I32, _I64):
            header["transaction_id"] = r.zigzag()
        elif fid == H_STATUS and ftype in (_I32, _I64):
            header["status"] = r.zigzag()
        else:
            r.skip(ftype)
    r.struct_end()

    reply: dict[str, Any] = {
        "server_ufrag": None,
        "vip_ip4": None,
        "vip_ip6": None,
        "accepted_client_audio_ssrc": None,
    }
    r.struct_begin()
    while True:
        f = r.field()
        if f is None:
            break
        fid, ftype = f
        if fid == B_JOIN_RESPONSE and ftype == _STRUCT:
            r.struct_begin()
            while True:
                inner = r.field()
                if inner is None:
                    break
                iid, itype = inner
                if iid == R_SERVER_UFRAG and itype == _BINARY:
                    reply["server_ufrag"] = r.string()
                elif iid == R_VIP_IP4 and itype == _BINARY:
                    reply["vip_ip4"] = r.string()
                elif iid == R_VIP_IP6 and itype == _BINARY:
                    reply["vip_ip6"] = r.string()
                elif iid == R_ACCEPTED_CLIENT_AUDIO_SSRC and itype in (_I32, _I64):
                    reply["accepted_client_audio_ssrc"] = r.zigzag()
                else:
                    r.skip(itype)
            r.struct_end()
        else:
            r.skip(ftype)
    r.struct_end()

    if header["transaction_id"] is None:
        raise SpikeProtocolError("JOIN reply missing transaction_id")
    if isinstance(header["status"], int) and header["status"] != 200:
        raise SpikeProtocolError(f"JOIN refused by server (status={header['status']})")
    return header, reply


# ---------------------------------------------------------------------------
# Ephemeral DTLS Identity + JSEP Offer/Answer SDP Helpers
# ---------------------------------------------------------------------------


def mint_server_identity() -> dict[str, str]:
    """Mint an ephemeral ECDSA P-256 X.509 cert + PKCS#8 private key for passive DTLS."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cosmos-edge")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    fingerprint = ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
    return {
        "fingerprint": fingerprint,
        "server_private_key": private_pem,
        "server_public_key": public_pem,
    }


def parse_offer_sdp(sdp: str) -> dict[str, Any]:
    """Validate and extract active peer attributes from a browser WebRTC Offer SDP."""
    if not isinstance(sdp, str) or not sdp.strip():
        raise SpikeProtocolError("Offer SDP must be non-empty.")
    if len(sdp.encode("utf-8")) > MAX_OFFER_SDP_BYTES:
        raise SpikeProtocolError("Offer SDP exceeds 32 KB limit.")

    lines = [ln.strip() for ln in sdp.splitlines() if ln.strip()]
    session_lines: list[str] = []
    media_sections: list[list[str]] = []
    current: list[str] | None = None

    for line in lines:
        if line.startswith("m="):
            current = [line]
            media_sections.append(current)
        elif current is None:
            session_lines.append(line)
        else:
            current.append(line)

    audio_sections = [sec for sec in media_sections if sec[0].startswith("m=audio ")]
    if len(audio_sections) != 1:
        raise SpikeProtocolError(f"Expected exactly 1 m=audio section, found {len(audio_sections)}.")
    if len(media_sections) != 1:
        raise SpikeProtocolError("Offer SDP must contain audio only for this voice spike.")

    audio = audio_sections[0]
    m_parts = audio[0].split()
    if len(m_parts) < 4:
        raise SpikeProtocolError("Malformed m=audio line in Offer SDP.")
    profile = m_parts[2]
    fmts = m_parts[3:]

    def _find_attr(prefix: str) -> str | None:
        for ln in audio[1:]:
            if ln.startswith(prefix):
                return ln[len(prefix) :].strip()
        for ln in session_lines:
            if ln.startswith(prefix):
                return ln[len(prefix) :].strip()
        return None

    ice_ufrag = _find_attr("a=ice-ufrag:")
    ice_pwd = _find_attr("a=ice-pwd:")
    fp_sha256 = _find_attr("a=fingerprint:sha-256 ")
    setup = (_find_attr("a=setup:") or "actpass").lower()
    mid = _find_attr("a=mid:") or "0"
    rtcp_mux = any(ln == "a=rtcp-mux" for ln in audio[1:])

    if setup not in ("actpass", "active"):
        raise SpikeProtocolError(f"Offer a=setup:{setup} cannot take active DTLS role.")

    has_bundle = any(ln.startswith("a=group:BUNDLE ") for ln in session_lines)

    direction = "sendrecv"
    for ln in audio[1:]:
        if ln in ("a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"):
            direction = ln[2:]
            break
    if direction != "sendrecv":
        raise SpikeProtocolError(f"Audio direction must be sendrecv, got {direction}.")

    opus_pt: int | None = None
    for ln in audio[1:]:
        m = re.match(r"^a=rtpmap:(\d+)\s+opus/48000(?:/2)?\b", ln, re.IGNORECASE)
        if m and m.group(1) in fmts:
            opus_pt = int(m.group(1))
            break
    if opus_pt is None:
        raise SpikeProtocolError("Offer SDP does not advertise opus/48000 audio codec.")

    ssrc: int | None = None
    for ln in audio[1:]:
        m = re.match(r"^a=ssrc:(\d+)\b", ln)
        if m:
            ssrc = int(m.group(1))
            break

    missing = [
        name
        for name, val in (
            ("ice-ufrag", ice_ufrag),
            ("ice-pwd", ice_pwd),
            ("fingerprint:sha-256", fp_sha256),
            ("audio ssrc", ssrc),
        )
        if not val
    ]
    if missing:
        raise SpikeProtocolError("Offer SDP missing: " + ", ".join(missing))

    return {
        "client_ufrag": ice_ufrag,
        "client_ice_pwd": ice_pwd,
        "client_dtls_fingerprint": f"sha-256 {fp_sha256}",
        "client_audio_ssrc": ssrc,
        "client_dtls_mode": "ACTIVE",
        "profile": profile,
        "mid": mid,
        "has_bundle": has_bundle,
        "rtcp_mux": rtcp_mux,
        "opus_pt": opus_pt,
        "opus_pt_matches_cosmos": opus_pt == COSMOS_OPUS_PT,
        "setup": setup,
    }


def _resolve_endpoint_hosts(endpoint: dict[str, Any], reply: dict[str, Any]) -> list[str]:
    hosts: list[str] = []
    for cand in (
        reply.get("vip_ip4") or endpoint.get("ip4"),
        reply.get("vip_ip6") or endpoint.get("ip6"),
    ):
        if cand and cand not in hosts:
            hosts.append(str(cand))
    if hosts:
        return hosts
    port = int(endpoint.get("port") or 3478)
    try:
        infos = socket.getaddrinfo(endpoint["host"], port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SpikeProtocolError(f"Could not resolve media endpoint host: {exc}") from exc
    for info in infos:
        addr = info[4][0]
        if addr not in hosts:
            hosts.append(addr)
    if not hosts:
        raise SpikeProtocolError("No IP addresses found for media endpoint.")
    return hosts


def build_answer_sdp(
    offer_info: dict[str, Any],
    endpoint: dict[str, Any],
    reply: dict[str, Any],
    server_identity: dict[str, str],
    *,
    transport_mode: str = "udp+tcp",
) -> str:
    """Synthesize JSEP-compatible remote Answer SDP for Cosmos ICE-lite (UDP primary + ICE-TCP passive)."""
    fingerprint = server_identity["fingerprint"]
    ufrag = reply.get("server_ufrag") or server_identity["server_ufrag"]
    port = int(endpoint.get("port") or 3478)
    hosts = _resolve_endpoint_hosts(endpoint, reply)
    mid = offer_info["mid"]
    profile = offer_info["profile"]
    opus_pt = offer_info["opus_pt"]

    lines = [
        "v=0",
        "o=- 0 2 IN IP4 127.0.0.1",
        "s=-",
        "t=0 0",
        "a=ice-lite",
    ]
    if offer_info["has_bundle"]:
        lines.append(f"a=group:BUNDLE {mid}")
    lines.extend(
        [
            f"m=audio {port} {profile} {opus_pt}",
            "c=IN IP4 0.0.0.0",
        ]
    )
    cand_id = 1
    for idx, host in enumerate(hosts):
        if transport_mode == "udp+tcp":
            udp_prio = 2130706431 - idx * 100
            lines.append(
                f"a=candidate:{cand_id} 1 udp {udp_prio} {host} {port} typ host"
            )
            cand_id += 1
        tcp_prio = 2122260224 - idx * 100
        lines.append(
            f"a=candidate:{cand_id} 1 tcp {tcp_prio} {host} {port} typ host tcptype passive"
        )
        cand_id += 1
    lines.extend(
        [
            "a=end-of-candidates",
            "a=rtcp:9 IN IP4 0.0.0.0",
            f"a=ice-ufrag:{ufrag}",
            f"a=ice-pwd:{server_identity['server_ice_pwd']}",
            f"a=fingerprint:sha-256 {fingerprint}",
            "a=setup:passive",
            f"a=mid:{mid}",
            "a=sendrecv",
        ]
    )
    if offer_info["rtcp_mux"]:
        lines.append("a=rtcp-mux")
    lines.extend(
        [
            f"a=rtpmap:{opus_pt} opus/48000/2",
            f"a=fmtp:{opus_pt} minptime=10;useinbandfec=1",
            "a=ssrc:200 cname:conversation_bot_audio",
            "a=ssrc:200 msid:cosmos_stream cosmos_audio",
        ]
    )
    return "\r\n".join(lines) + "\r\n"


def redact_sdp(sdp: str) -> str:
    return re.sub(r"(?m)^(a=ice-pwd:).*$", r"\1[REDACTED]", sdp or "")


# ---------------------------------------------------------------------------
# Voice Noise-XX Gateway Wrapper (compatible with vendored muse-cli v0.3.16)
# ---------------------------------------------------------------------------


class _SpikeVoiceGateway(Gateway):
    """Hatch Noise-XX gateway supporting app_id=hatch-web, x-app-id, and optional proxy."""

    def __init__(
        self,
        vm_id: str,
        hatch_token: str,
        *,
        proxy_url: str = "",
        timeout: float = 20.0,
    ) -> None:
        self.vm_id = vm_id
        url = (
            f"wss://{GATEWAY_HOST}/v1/noise?vm_id={urllib.parse.quote(vm_id, safe='')}"
            f"&auth_token={urllib.parse.quote(hatch_token, safe='')}"
            f"&app_id={HATCH_APP_ID}"
        )
        self.ws = WebSocket()
        status: int | None = None

        def _header_cb(line: bytes) -> int:
            nonlocal status
            m = re.match(rb"HTTP/\S+ (\d{3})(?:\s|$)", line)
            if m:
                status = int(m[1])
            return len(line)

        connect_kwargs: dict[str, Any] = {
            "impersonate": "chrome",
            "timeout": timeout,
            "verify": True,
            "curl_options": {CurlOpt.HEADERFUNCTION: _header_cb},
        }
        if proxy_url:
            connect_kwargs["proxy"] = proxy_url

        try:
            self.ws.connect(url, **connect_kwargs)
        except CurlError as exc:
            self.close()
            if isinstance(exc, rq.exceptions.Timeout) or exc.code == CurlECode.OPERATION_TIMEDOUT:
                raise GatewayTimeoutError("Voice gateway connect timed out") from None
            if status in (401, 403):
                raise GatewayUpgradeAuthError(f"Voice gateway upgrade rejected: HTTP {status}") from None
            if status in (502, 503, 504):
                raise GatewayWakeNeededError(f"Voice gateway refused upgrade: HTTP {status}") from None
            raise TransientGatewayError(
                f"Voice gateway WebSocket error (curl={exc.code}, status={status})"
            ) from None
        except TimeoutError as exc:
            self.close()
            raise GatewayTimeoutError(str(exc)) from exc

        try:
            noise = NoiseConnection.from_name(b"Noise_XX_25519_AESGCM_SHA256")
            noise.set_as_initiator()
            noise.set_keypair_from_private_bytes(Keypair.STATIC, os.urandom(32))
            noise.start_handshake()
            self.ws.send_bytes(bytes(noise.write_message(b"")), timeout=timeout)
            m2, _ = self.ws.recv(timeout=timeout)
            noise.read_message(bytes(m2))
            self.ws.send_bytes(bytes(noise.write_message(b"")), timeout=timeout)
            assert noise.handshake_finished
        except (WebSocketTimeout, rq.exceptions.Timeout):
            self.close()
            raise GatewayTimeoutError("Voice gateway Noise handshake timed out") from None
        except BaseException:
            self.close()
            raise

        self.noise = noise
        self.stream = 1
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._chunks: dict[int, dict[int, bytes]] = {}

    def _open(
        self,
        method: str,
        path_params: dict[str, Any] | None = None,
        body: Any = None,
        query: dict[str, Any] | None = None,
        route: dict[str, Any] | None = None,
    ) -> int:
        route = route or ROUTES[method]
        path = route["path"]
        for k, v in (path_params or {}).items():
            path = path.replace("{" + k + "}", urllib.parse.quote(str(v), safe=""))
        if query:
            qs = urllib.parse.urlencode(
                {k: v for k, v in query.items() if v is not None}, doseq=True
            )
            if qs:
                path = path + ("&" if "?" in path else "?") + qs
        if route.get("requestBody") == "empty":
            body = None
        raw = (
            b""
            if body is None
            else (body if isinstance(body, bytes) else json.dumps(body).encode("utf-8"))
        )
        req = ApplicationRequest(verb=route["http"], path=path, body=raw, end_body=True)
        h = req.headers.add()
        h.key = "x-request-id"
        h.value = str(uuid.uuid4())
        if method in VOICE_APP_ID_METHODS:
            app_h = req.headers.add()
            app_h.key = "x-app-id"
            app_h.value = HATCH_APP_ID
        if raw:
            h2 = req.headers.add()
            h2.key = "content-type"
            h2.value = "application/json"
        frame = ServiceFrame(stream_id=self.stream)
        frame.request.CopyFrom(req)
        sid = self.stream
        self.stream += 1
        self._send_envelope(
            SERVICE_IDS.get(route.get("service", "daemon"), 0),
            frame.SerializeToString(),
        )
        return sid


# ---------------------------------------------------------------------------
# Credential / Env Helpers
# ---------------------------------------------------------------------------


def parse_dotenv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        out[key] = val
    return out


def resolve_db_path(explicit_db: str | None, env_map: dict[str, str]) -> Path:
    if explicit_db:
        return Path(explicit_db).expanduser().resolve()
    configured = env_map.get("WARDEN_DB_PATH") or os.environ.get("WARDEN_DB_PATH") or ""
    if configured:
        cand = Path(configured)
        if cand.exists():
            return cand.resolve()
    return (_REPO_ROOT / "data" / "warden.db").resolve()


def list_db_accounts(db_path: Path) -> list[dict[str, Any]]:
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite DB not found at {db_path}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id, name, status, vm_id, enabled FROM accounts ORDER BY created_at ASC, id ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def load_account_credentials(
    account_id: str,
    db_path: Path,
    master_key: str,
) -> dict[str, Any]:
    if not master_key.strip():
        raise ValueError("WARDEN_MASTER_KEY is required to decrypt account cookies from warden.db.")
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite DB not found at {db_path}")
    box = SecretBox(master_key)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT id, name, status, vm_id, enabled, cookies_enc FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        raise KeyError(f"Account `{account_id}` not found in {db_path}")
    cookies = box.decrypt_str(row["cookies_enc"])
    return {
        "account_id": row["id"],
        "account_name": row["name"],
        "status": row["status"],
        "vm_id": row["vm_id"],
        "enabled": bool(row["enabled"]),
        "cookies": cookies,
    }


# ---------------------------------------------------------------------------
# Spike Runtime State & Signaling Operations
# ---------------------------------------------------------------------------


class SpikeController:
    """In-memory controller for one live voice call spike at a time."""

    def __init__(
        self,
        *,
        account_label: str,
        cookies: str,
        vm_id: str | None,
        proxy_url: str,
        proxy_wss_mode: str,
    ) -> None:
        self.account_label = account_label
        self._cookies = cookies
        self.vm_id = (vm_id or "").strip() or None
        self.client = MuseClient(
            http_timeout_sec=15.0,
            gateway_timeout_sec=20.0,
            proxy_url=proxy_url,
            proxy_wss_mode=proxy_wss_mode,
        )
        self._lock = threading.Lock()
        self._starting = False
        self._ending = False
        self._active_call: dict[str, Any] | None = None
        self._created_side_sessions: set[str] = set()
        self._last_side_session_id: str | None = None
        self._last_main_baseline_seq: int = 0

    def _resolve_tokens(self) -> tuple[str, str, str]:
        access_token = self.client.fetch_access_token(self._cookies)
        vm_id = self.vm_id
        if not vm_id:
            info = self.client.fetch_session_info(self._cookies)
            vm_id = str(info["vm_id"]).strip()
            self.vm_id = vm_id
        hatch_token = self.client.fetch_hatch_token(self._cookies, access_token, vm_id)
        return vm_id, access_token, hatch_token

    def _open_voice_gw_once(
        self,
        vm_id: str,
        hatch_token: str,
        *,
        use_proxy: bool,
    ) -> _SpikeVoiceGateway:
        proxy = self.client.proxy_url if use_proxy else ""
        return _SpikeVoiceGateway(vm_id=vm_id, hatch_token=hatch_token, proxy_url=proxy)

    def connect_voice_gateway(self, *, allow_wake: bool = True) -> _SpikeVoiceGateway:
        vm_id, access_token, hatch_token = self._resolve_tokens()
        mode = self.client.proxy_wss_mode
        has_proxy = bool(self.client.proxy_url)

        def _try_connect() -> _SpikeVoiceGateway:
            if not has_proxy or mode == "direct":
                return self._open_voice_gw_once(vm_id, hatch_token, use_proxy=False)
            if mode == "always":
                return self._open_voice_gw_once(vm_id, hatch_token, use_proxy=True)
            try:
                return self._open_voice_gw_once(vm_id, hatch_token, use_proxy=False)
            except GatewayUpgradeAuthError:
                return self._open_voice_gw_once(vm_id, hatch_token, use_proxy=True)

        woke = False
        for attempt in range(4):
            try:
                return _try_connect()
            except GatewayWakeNeededError:
                if not allow_wake or attempt >= 3:
                    raise
                if not woke:
                    woke = True
                    self.client.wake_vm(self._cookies, access_token, vm_id, retry_count=attempt)
                time.sleep(3.0)
        raise GatewayWakeNeededError("VM stayed sleeping during voice spike connect")

    def check_capabilities(self) -> dict[str, Any]:
        gw = self.connect_voice_gateway(allow_wake=True)
        try:
            endpoint = gw.call_json(
                "voice.calls.media_endpoint",
                query={"enable_media_to_cosmos": "true"},
                timeout=8.0,
            )
            active_voice: Any = None
            active_voice_err: str | None = None
            try:
                active_voice = gw.call_json("voice.active_voice", timeout=5.0)
            except Exception as exc:
                active_voice_err = sanitize_error(str(exc))
            return {
                "vm_id": self.vm_id,
                "endpoint": endpoint,
                "active_voice": active_voice,
                "active_voice_error": active_voice_err,
            }
        finally:
            gw.close()

    def start_call(
        self,
        *,
        offer_sdp: str,
        isolated_session: bool = True,
        keep_gateway_open: bool = False,
        device_mode: str = "app-audio",
        transport_mode: str = "udp+tcp",
    ) -> dict[str, Any]:
        offer_info = parse_offer_sdp(offer_sdp)
        with self._lock:
            if self._starting or self._ending or self._active_call is not None:
                raise RuntimeError("A spike call is already starting, active, or ending.")
            self._starting = True

        gw: _SpikeVoiceGateway | None = None
        created_side_session: str | None = None
        main_baseline_seq = 0
        kept_gw = False
        join_sent = False
        started_at: dt.datetime | None = None
        remote_call_id = str(uuid.uuid4())
        client_session_id = str(secrets.randbits(32))
        try:
            gw = self.connect_voice_gateway(allow_wake=True)
            main_hist = gw.call_json("chat.history", body={"limit": 3}, timeout=8.0)
            main_baseline_seq = max(
                (int(ev.get("seq") or 0) for ev in main_hist.get("chat_events", [])),
                default=0,
            )

            if isolated_session:
                started = gw.call_json(
                    "session.start",
                    body={
                        "method": "/api/session/start",
                        "params": {"origin": "fresh", "lifecycle": "persistent"},
                    },
                    timeout=10.0,
                )
                created_side_session = str(
                    (started or {}).get("session_id") or (started or {}).get("id") or ""
                ).strip()
                if not created_side_session:
                    raise SpikeProtocolError("session.start returned no session_id")
                with self._lock:
                    self._created_side_sessions.add(created_side_session)
                    self._last_side_session_id = created_side_session
                    self._last_main_baseline_seq = main_baseline_seq
                try:
                    gw.call_json(
                        "session.rename",
                        body={"session_id": created_side_session, "title": "[warden-voice-spike]"},
                        timeout=5.0,
                    )
                except Exception:
                    pass

            ep_raw = gw.call_json(
                "voice.calls.media_endpoint",
                query={"enable_media_to_cosmos": "true"},
                timeout=8.0,
            )
            if not isinstance(ep_raw, dict) or not ep_raw.get("host"):
                raise SpikeProtocolError("voice.calls.media_endpoint returned no host")
            if not ep_raw.get("enable_media_to_cosmos"):
                raise SpikeProtocolError("Account does not have enable_media_to_cosmos=true")
            endpoint = {
                "host": ep_raw["host"],
                "port": ep_raw.get("port") or 3478,
                "vip_type": ep_raw.get("vip_type") or "UNKNOWN",
                "ip4": ep_raw.get("ip4_address"),
                "ip6": ep_raw.get("ip6_address"),
            }

            server_identity = mint_server_identity()
            server_identity["server_ufrag"] = secrets.token_hex(8)
            server_identity["server_ice_pwd"] = base64.b64encode(secrets.token_bytes(18)).decode("ascii")

            transaction_id = secrets.randbelow(0x7FFFFFFF) + 1
            edgeray_vip = endpoint["ip4"] or endpoint["ip6"] or endpoint["host"]

            join_struct = {
                "client_ufrag": offer_info["client_ufrag"],
                "client_ice_pwd": offer_info["client_ice_pwd"],
                "client_dtls_fingerprint": offer_info["client_dtls_fingerprint"],
                "client_dtls_mode": offer_info["client_dtls_mode"],
                "client_audio_ssrc": offer_info["client_audio_ssrc"],
                "server_ufrag": server_identity["server_ufrag"],
                "server_ice_pwd": server_identity["server_ice_pwd"],
                "server_private_key": server_identity["server_private_key"],
                "server_public_key": server_identity["server_public_key"],
                "edgeray_vip": edgeray_vip,
                "vip_type": endpoint["vip_type"],
                "use_case": HATCH_USE_CASE,
                "ai_session_calling_params": encode_calling_params(created_side_session),
                "app_messages": {
                    "joining_context": {"peer_id": META_AI_CALLEE, "is_meta_ai_call": True},
                    "meta_ai_session_metadata": {
                        "entry_point": "user_initiated",
                        "call_trigger": "user_initiated",
                        "is_experimental_mode": "0",
                        "psi_enabled": "0",
                        "psi_per_query_opt_in_enabled": "0",
                        "video_embodiment_enabled": "0",
                        "use_case": str(HATCH_USE_CASE),
                        "bot_id": META_AI_CALLEE,
                        "enable_genai_unified_response": "true",
                    },
                },
            }
            payload_b64 = encode_join_payload(client_session_id, transaction_id, join_struct)

            join_body: dict[str, Any] = {
                "call_id": remote_call_id,
                "call_media_type": "audio",
                "enable_media_to_cosmos": True,
                "payload_b64": payload_b64,
            }
            if device_mode == "app-audio":
                join_body["device"] = "app-audio"
            if created_side_session:
                join_body["thread_id"] = created_side_session

            join_sent = True
            started_at = dt.datetime.now(dt.timezone.utc)
            answer_raw = gw.call_json("voice.calls.join", body=join_body, timeout=12.0)
            started_at = dt.datetime.now(dt.timezone.utc)
            raw_reply_b64 = answer_raw.get("payload_b64") if isinstance(answer_raw, dict) else None
            if not raw_reply_b64:
                raise SpikeProtocolError("voice.calls.join returned no payload_b64")
            header, reply = parse_join_reply(raw_reply_b64)

            answer_sdp = build_answer_sdp(
                offer_info,
                endpoint,
                reply,
                server_identity,
                transport_mode=transport_mode,
            )

            with self._lock:
                self._active_call = {
                    "call_id": remote_call_id,
                    "client_session_id": client_session_id,
                    "started_at": started_at,
                    "isolated_session": isolated_session,
                    "muse_session_id": created_side_session,
                    "main_baseline_seq": main_baseline_seq,
                    "keep_gateway_open": keep_gateway_open,
                    "gw": gw if keep_gateway_open else None,
                }
                self._last_side_session_id = created_side_session
                self._last_main_baseline_seq = main_baseline_seq
                kept_gw = keep_gateway_open

            return {
                "call_id": remote_call_id,
                "client_session_id": client_session_id,
                "answer_sdp": answer_sdp,
                "answer_sdp_redacted": redact_sdp(answer_sdp),
                "offer_parsed": {
                    "profile": offer_info["profile"],
                    "opus_pt": offer_info["opus_pt"],
                    "opus_pt_matches_cosmos": offer_info["opus_pt_matches_cosmos"],
                    "mid": offer_info["mid"],
                    "client_audio_ssrc": offer_info["client_audio_ssrc"],
                },
                "endpoint": endpoint,
                "reply_meta": {
                    "header_status": header["status"],
                    "server_ufrag_updated": bool(reply.get("server_ufrag")),
                    "vip_ip4": reply.get("vip_ip4"),
                    "vip_ip6": reply.get("vip_ip6"),
                    "accepted_client_audio_ssrc": reply.get("accepted_client_audio_ssrc"),
                    "ssrc_matched": reply.get("accepted_client_audio_ssrc")
                    in (None, offer_info["client_audio_ssrc"]),
                },
                "isolated_session": isolated_session,
                "muse_session_id": created_side_session,
                "main_baseline_seq": main_baseline_seq,
                "keep_gateway_open": keep_gateway_open,
                "device_mode": device_mode,
                "transport_mode": transport_mode,
            }
        except Exception:
            if join_sent and started_at is not None:
                with self._lock:
                    self._active_call = {
                        "call_id": remote_call_id,
                        "client_session_id": client_session_id,
                        "started_at": started_at,
                        "isolated_session": isolated_session,
                        "muse_session_id": created_side_session,
                        "main_baseline_seq": main_baseline_seq,
                        "keep_gateway_open": False,
                        "gw": None,
                    }
            raise
        finally:
            with self._lock:
                self._starting = False
            if not kept_gw and gw is not None:
                gw.close()

    def end_call(self) -> dict[str, Any]:
        with self._lock:
            if self._ending:
                raise RuntimeError("A spike call hang-up is already in progress.")
            call = self._active_call
            if call is None:
                return {"ended": False, "detail": "No active spike call."}
            self._ending = True

        gw = call.get("gw")
        opened_fresh_gw = gw is None
        t0 = time.monotonic()
        ended_ok = False
        try:
            if gw is None:
                gw = self.connect_voice_gateway(allow_wake=True)
            ended_at = max(
                dt.datetime.now(dt.timezone.utc),
                call["started_at"] + dt.timedelta(milliseconds=1),
            )
            body: dict[str, Any] = {
                "call_id": call["call_id"],
                "client_session_id": call["client_session_id"],
                "call_started_at": call["started_at"]
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z"),
                "call_ended_at": ended_at.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            }
            if call.get("muse_session_id"):
                body["thread_id"] = call["muse_session_id"]
            res = gw.call_json("voice.end_call", body=body, timeout=10.0)
            ended_ok = True
            return {
                "ended": True,
                "ok": isinstance(res, dict) and res.get("ok") is True,
                "response": res,
                "used_fresh_gateway": opened_fresh_gw,
                "muse_session_id": call.get("muse_session_id"),
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
        finally:
            if gw is not None:
                gw.close()
            with self._lock:
                if ended_ok and self._active_call is call:
                    self._active_call = None
                elif not ended_ok and self._active_call is call:
                    call["gw"] = None
                self._ending = False

    @staticmethod
    def _summarize_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for ev in sorted(events, key=lambda e: int(e.get("seq") or 0)):
            payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            if _muse_fmt_event is not None:
                formatted = _muse_fmt_event(ev)
                kind = formatted.get("role") or ev.get("kind") or ev.get("type") or "event"
                text = str(formatted.get("text") or "")
            else:
                kind = payload.get("role") or ev.get("event_name") or ev.get("kind") or ev.get("type") or "event"
                text = str(
                    payload.get("display_text")
                    or payload.get("content")
                    or ev.get("text")
                    or ev.get("content")
                    or payload.get("text")
                    or payload.get("transcript")
                    or ""
                )
            out.append(
                {
                    "seq": ev.get("seq"),
                    "kind": str(kind),
                    "at_ms": ev.get("at_ms") or ev.get("created_at_ms") or payload.get("at_ms"),
                    "text_preview": " ".join(text.split())[:180],
                }
            )
        return out

    def inspect_history(self, session_id: str | None = None) -> dict[str, Any]:
        sid = (session_id or self._last_side_session_id or "").strip() or None
        gw = self.connect_voice_gateway(allow_wake=True)
        try:
            main_res = gw.call_json("chat.history", body={"limit": 8}, timeout=8.0)
            main_events = self._summarize_events(main_res.get("chat_events", []))
            new_main = [
                ev for ev in main_events if int(ev.get("seq") or 0) > self._last_main_baseline_seq
            ]
            side_events: list[dict[str, Any]] | None = None
            side_err: str | None = None
            if sid:
                try:
                    side_res = gw.call_json(
                        "chat.history",
                        body={"limit": 12, "session_id": sid},
                        timeout=8.0,
                    )
                    side_events = self._summarize_events(side_res.get("chat_events", []))
                except GatewayError as exc:
                    side_err = f"HTTP {exc.status}: {sanitize_error(str(exc.payload))}"
            return {
                "main_baseline_seq": self._last_main_baseline_seq,
                "main_new_events": new_main,
                "main_recent_events": main_events,
                "side_session_id": sid,
                "side_events": side_events,
                "side_error": side_err,
            }
        finally:
            gw.close()

    def delete_side_chat(self, session_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            sid = (session_id or self._last_side_session_id or "").strip()
            if not sid:
                raise SpikeProtocolError("No side-chat session_id recorded to delete.")
            if sid not in self._created_side_sessions:
                raise SpikeProtocolError("Refusing to delete a session_id not created by this spike run.")
        gw = self.connect_voice_gateway(allow_wake=True)
        try:
            del_res = gw.call_json(
                "session.delete",
                body={"method": "/api/session/delete", "session_id": sid},
                timeout=10.0,
            )
            with self._lock:
                self._created_side_sessions.discard(sid)
                if self._last_side_session_id == sid:
                    self._last_side_session_id = None
            main_res = gw.call_json("chat.history", body={"limit": 8}, timeout=8.0)
            main_events = self._summarize_events(main_res.get("chat_events", []))
            new_main = [
                ev for ev in main_events if int(ev.get("seq") or 0) > self._last_main_baseline_seq
            ]
            return {
                "deleted_session_id": sid,
                "delete_response": del_res,
                "main_new_events_after_delete": new_main,
            }
        finally:
            gw.close()


# ---------------------------------------------------------------------------
# Embedded Diagnostic Web Page
# ---------------------------------------------------------------------------

_HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>muse-warden · Phase 0 Voice Spike</title>
  <style>
    :root { color-scheme: dark; --bg:#0d1117; --card:#161b22; --bd:#30363d; --fg:#e6edf3; --muted:#8b949e; --acc:#58a6ff; --ok:#3fb950; --warn:#d29922; --err:#f85149; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--fg); padding:20px; }
    .wrap { max-width:960px; margin:0 auto; display:grid; gap:14px; }
    .card { background:var(--card); border:1px solid var(--bd); border-radius:10px; padding:14px 16px; }
    .row { display:flex; flex-wrap:wrap; align-items:center; gap:10px; }
    .between { justify-content:space-between; }
    h1 { margin:0; font-size:18px; }
    h2 { margin:0 0 8px 0; font-size:14px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; }
    .pill { padding:3px 9px; border-radius:999px; font-size:12px; border:1px solid var(--bd); background:#21262d; }
    .pill.ok { border-color:#238636; color:var(--ok); }
    .pill.warn { border-color:#9e6a03; color:var(--warn); }
    .pill.err { border-color:#da3633; color:var(--err); }
    button { cursor:pointer; border-radius:6px; border:1px solid var(--bd); background:#21262d; color:var(--fg); padding:7px 12px; font-size:13px; }
    button.primary { background:#238636; border-color:#2ea043; font-weight:600; }
    button.danger { background:#b62324; border-color:#f85149; font-weight:600; }
    button:disabled { opacity:.45; cursor:not-allowed; }
    select { background:#0d1117; color:var(--fg); border:1px solid var(--bd); border-radius:6px; padding:6px 8px; font-size:13px; }
    label.opt { display:inline-flex; align-items:center; gap:6px; font-size:13px; cursor:pointer; }
    .meter-wrap { height:10px; background:#0d1117; border:1px solid var(--bd); border-radius:999px; overflow:hidden; flex:1; min-width:140px; }
    .meter-bar { height:100%; width:0%; background:linear-gradient(90deg,#238636,#58a6ff); transition:width 60ms linear; }
    pre { margin:0; background:#0d1117; border:1px solid var(--bd); border-radius:8px; padding:10px; max-height:280px; overflow:auto; font-size:12px; white-space:pre-wrap; word-break:break-word; }
    .grid2 { display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:8px; }
    .kv { background:#0d1117; border:1px solid var(--bd); border-radius:6px; padding:8px 10px; }
    .kv .k { font-size:11px; color:var(--muted); }
    .kv .v { font-size:13px; margin-top:2px; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="card row between">
    <div>
      <h1>Phase 0 Voice Spike · Cosmos WebRTC</h1>
      <div class="mono" style="color:var(--muted); margin-top:4px;">Account: __ACCOUNT_LABEL__</div>
    </div>
    <div class="row">
      <span id="statePill" class="pill">Idle</span>
      <span id="timerPill" class="pill mono">00:00</span>
      <button id="btnCaps">Check Capabilities</button>
    </div>
  </div>

  <div id="secCtxWarn" class="card" style="display:none; border-color:#da3633; color:var(--err);">
    Not in a Secure Context (HTTPS or 127.0.0.1/localhost required for getUserMedia microphone access).
  </div>

  <div class="card" style="display:grid; gap:12px;">
    <h2>Call Options &amp; Controls</h2>
    <div class="row">
      <label class="opt"><input type="checkbox" id="optIsolated" checked /> Isolated side chat (session.start + thread_id)</label>
      <label class="opt"><input type="checkbox" id="optCloseWs" /> Close Noise WS right after JOIN</label>
      <label class="opt">device field:
        <select id="optDevice">
          <option value="app-audio" selected>app-audio (muse-cli)</option>
          <option value="omit">omit (muse-gadget-sdk)</option>
        </select>
      </label>
      <label class="opt">Transport:
        <select id="optTransport">
          <option value="udp+tcp" selected>UDP primary + TCP fallback (recommended)</option>
          <option value="tcp-only">TCP passive only (muse-cli)</option>
        </select>
      </label>
      <label class="opt">Mic:
        <select id="micSelect"><option value="">Default microphone</option></select>
      </label>
    </div>
    <div class="row">
      <button id="btnCall" class="primary">Start Call</button>
      <button id="btnMute" disabled>Mute Mic</button>
      <button id="btnHangup" class="danger" disabled>Hang Up</button>
      <button id="btnEnableAudio" style="display:none;" class="primary">Click to Enable Audio</button>
      <button id="btnHistory">Check Side vs Main History</button>
      <input id="sideSessionInput" class="mono" placeholder="side session_id..." style="background:#0d1117; color:var(--fg); border:1px solid var(--bd); border-radius:6px; padding:6px 8px; width:260px;" />
      <button id="btnDeleteSide" disabled>Delete Side Chat</button>
    </div>
    <div class="row">
      <span class="mono" style="color:var(--muted);">Mic level:</span>
      <div class="meter-wrap"><div id="micBar" class="meter-bar"></div></div>
      <span id="icePill" class="pill mono">ICE: new</span>
      <span id="dtlsPill" class="pill mono">DTLS: new</span>
      <span id="pcPill" class="pill mono">PC: new</span>
    </div>
    <audio id="remoteAudio" autoplay playsinline></audio>
  </div>

  <div class="card">
    <h2>Live WebRTC getStats() Diagnostics</h2>
    <div class="grid2">
      <div class="kv"><div class="k">Selected Candidate Pair</div><div id="stPair" class="v mono">—</div></div>
      <div class="kv"><div class="k">RTT / Jitter</div><div id="stRtt" class="v mono">—</div></div>
      <div class="kv"><div class="k">Outbound Audio (packets / bytes)</div><div id="stOut" class="v mono">—</div></div>
      <div class="kv"><div class="k">Inbound Audio (packets / bytes)</div><div id="stIn" class="v mono">—</div></div>
      <div class="kv"><div class="k">STUN (req / resp / consent)</div><div id="stStun" class="v mono">—</div></div>
      <div class="kv"><div class="k">Last RX Audio</div><div id="stRx" class="v mono">—</div></div>
    </div>
  </div>

  <div class="card">
    <h2>Event &amp; Isolation Log (Secrets Redacted)</h2>
    <pre id="logBox"></pre>
  </div>
</div>

<script>
(() => {
  const $ = (id) => document.getElementById(id);
  const logBox = $("logBox");
  let callGen = 0;
  let pc = null;
  let localStream = null;
  let audioCtx = null;
  let meterTimer = null;
  let statsTimer = null;
  let clockTimer = null;
  let callStartedMs = 0;
  let activeCallId = null;
  let lastSideSessionId = null;
  let muted = false;
  let lastInPackets = 0;
  let lastInChangeMs = 0;
  let lastStatsSummary = {};

  function syncSideSessionUi() {
    const val = ($("sideSessionInput").value || "").trim();
    $("btnDeleteSide").disabled = !val;
  }
  $("sideSessionInput").oninput = syncSideSessionUi;

  if (!window.isSecureContext) {
    $("secCtxWarn").style.display = "block";
  }

  function log(msg, obj = null) {
    const ts = new Date().toLocaleTimeString();
    const line = obj !== null ? `[${ts}] ${msg}\n${JSON.stringify(obj, null, 2)}` : `[${ts}] ${msg}`;
    logBox.textContent = `${line}\n${logBox.textContent}`.slice(0, 24000);
  }

  function setState(label, cls = "") {
    const el = $("statePill");
    el.textContent = label;
    el.className = "pill" + (cls ? " " + cls : "");
  }

  function fmtDur(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    return String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
  }

  async function refreshMics() {
    if (!navigator.mediaDevices?.enumerateDevices) return;
    const devs = await navigator.mediaDevices.enumerateDevices();
    const sel = $("micSelect");
    const prev = sel.value;
    sel.innerHTML = '<option value="">Default microphone</option>';
    for (const d of devs.filter((x) => x.kind === "audioinput")) {
      const opt = document.createElement("option");
      opt.value = d.deviceId;
      opt.textContent = d.label || `Microphone (${d.deviceId.slice(0, 6)})`;
      sel.appendChild(opt);
    }
    if (prev) sel.value = prev;
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  }

  function startMicMeter(stream) {
    try {
      audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      const src = audioCtx.createMediaStreamSource(stream);
      const analyser = audioCtx.createAnalyser();
      analyser.fftSize = 256;
      src.connect(analyser);
      const buf = new Uint8Array(analyser.frequencyBinCount);
      meterTimer = setInterval(() => {
        analyser.getByteTimeDomainData(buf);
        let sum = 0;
        for (let i = 0; i < buf.length; i++) {
          const v = (buf[i] - 128) / 128;
          sum += v * v;
        }
        const rms = Math.sqrt(sum / buf.length);
        $("micBar").style.width = Math.min(100, Math.round(rms * 280)) + "%";
      }, 80);
    } catch (e) {
      log("Mic meter unavailable: " + e.message);
    }
  }

  function startStatsLoop(peer) {
    statsTimer = setInterval(async () => {
      if (!peer) return;
      try {
        const stats = await peer.getStats();
        let selectedPair = null;
        const locals = new Map();
        const remotes = new Map();
        let outStat = null;
        let inStat = null;
        let dtlsState = "—";
        stats.forEach((r) => {
          if (r.type === "local-candidate") locals.set(r.id, r);
          else if (r.type === "remote-candidate") remotes.set(r.id, r);
          else if (r.type === "candidate-pair" && (r.nominated || r.state === "succeeded")) selectedPair = r;
          else if (r.type === "transport") {
            dtlsState = r.dtlsState || "—";
            if (!selectedPair && r.selectedCandidatePairId) selectedPair = stats.get(r.selectedCandidatePairId);
          } else if (r.type === "outbound-rtp" && r.kind === "audio") outStat = r;
          else if (r.type === "inbound-rtp" && r.kind === "audio") inStat = r;
        });
        $("dtlsPill").textContent = "DTLS: " + dtlsState;
        if (selectedPair) {
          const lc = locals.get(selectedPair.localCandidateId);
          const rc = remotes.get(selectedPair.remoteCandidateId);
          const lTxt = lc ? `${lc.protocol}:${lc.address || lc.ip}:${lc.port}(${lc.candidateType})` : "?";
          const rTxt = rc ? `${rc.protocol}:${rc.address || rc.ip}:${rc.port}(${rc.tcpType || rc.candidateType})` : "?";
          $("stPair").textContent = `${lTxt} -> ${rTxt}`;
          const rtt = selectedPair.currentRoundTripTime != null ? Math.round(selectedPair.currentRoundTripTime * 1000) + "ms" : "—";
          const jit = inStat?.jitter != null ? Math.round(inStat.jitter * 1000) + "ms" : "—";
          $("stRtt").textContent = `RTT ${rtt} · Jitter ${jit}`;
          $("stStun").textContent = `${selectedPair.requestsSent ?? 0} / ${selectedPair.responsesReceived ?? 0} / ${selectedPair.consentRequestsSent ?? 0}`;
        }
        if (outStat) $("stOut").textContent = `${outStat.packetsSent || 0} pkts / ${outStat.bytesSent || 0} B`;
        if (inStat) {
          const rxPkts = inStat.packetsReceived || 0;
          if (rxPkts > lastInPackets) {
            lastInPackets = rxPkts;
            lastInChangeMs = Date.now();
          }
          $("stIn").textContent = `${rxPkts} pkts / ${inStat.bytesReceived || 0} B`;
          if (inStat.lastPacketReceivedTimestamp) {
            const ageSec = Math.max(0, (Date.now() - inStat.lastPacketReceivedTimestamp) / 1000).toFixed(1);
            $("stRx").textContent = `${ageSec}s ago (RTP ts)`;
          } else if (lastInChangeMs > 0) {
            const ageSec = Math.max(0, (Date.now() - lastInChangeMs) / 1000).toFixed(1);
            $("stRx").textContent = `${ageSec}s ago`;
          }
        }
        lastStatsSummary = {
          ice: peer.iceConnectionState,
          pc: peer.connectionState,
          dtls: dtlsState,
          outPkts: outStat?.packetsSent ?? null,
          inPkts: inStat?.packetsReceived ?? null,
          stunReq: selectedPair?.requestsSent ?? null,
          stunResp: selectedPair?.responsesReceived ?? null,
          consentReq: selectedPair?.consentRequestsSent ?? null,
        };
      } catch (_) {}
    }, 1000);
  }

  function cleanupLocalMedia() {
    clearInterval(meterTimer); meterTimer = null;
    clearInterval(statsTimer); statsTimer = null;
    clearInterval(clockTimer); clockTimer = null;
    $("micBar").style.width = "0%";
    if (audioCtx) { audioCtx.close().catch(() => {}); audioCtx = null; }
    if (localStream) {
      for (const t of localStream.getTracks()) t.stop();
      localStream = null;
    }
    if (pc) {
      try { pc.close(); } catch (_) {}
      pc = null;
    }
    const audioEl = $("remoteAudio");
    audioEl.srcObject = null;
    $("btnEnableAudio").style.display = "none";
    $("btnMute").disabled = true;
    $("btnHangup").disabled = true;
    $("btnCall").disabled = false;
    muted = false;
    $("btnMute").textContent = "Mute Mic";
  }

  $("btnCaps").onclick = async () => {
    try {
      log("Checking voice capabilities...");
      const res = await api("/api/spike/capabilities");
      log("Capabilities OK", res);
    } catch (e) {
      log("Capabilities FAILED: " + e.message);
    }
  };

  $("btnEnableAudio").onclick = async () => {
    try {
      await $("remoteAudio").play();
      $("btnEnableAudio").style.display = "none";
    } catch (e) {
      log("Audio play error: " + e.message);
    }
  };

  $("btnMute").onclick = () => {
    if (!localStream) return;
    muted = !muted;
    for (const t of localStream.getAudioTracks()) t.enabled = !muted;
    $("btnMute").textContent = muted ? "Unmute Mic" : "Mute Mic";
    log(muted ? "Mic muted" : "Mic unmuted");
  };

  $("btnCall").onclick = async () => {
    const myGen = ++callGen;
    $("btnCall").disabled = true;
    $("btnHangup").disabled = false;
    setState("Mic...", "warn");
    try {
      const micId = $("micSelect").value;
      localStream = await navigator.mediaDevices.getUserMedia({
        audio: {
          ...(micId ? { deviceId: { exact: micId } } : {}),
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
      });
      await refreshMics();
      if (myGen !== callGen) { cleanupLocalMedia(); return; }

      startMicMeter(localStream);
      pc = new RTCPeerConnection({ iceServers: [] });
      lastInPackets = 0;
      lastInChangeMs = 0;
      lastStatsSummary = {};
      $("icePill").textContent = "ICE: " + pc.iceConnectionState;
      $("dtlsPill").textContent = "DTLS: new";
      $("pcPill").textContent = "PC: " + pc.connectionState;

      pc.oniceconnectionstatechange = () => {
        if (!pc) return;
        $("icePill").textContent = "ICE: " + pc.iceConnectionState;
        log(`ICE state -> ${pc.iceConnectionState} (t=${callStartedMs ? fmtDur(Date.now() - callStartedMs) : "00:00"})`, lastStatsSummary);
        if (pc.iceConnectionState === "connected" || pc.iceConnectionState === "completed") {
          setState("Live", "ok");
        } else if (pc.iceConnectionState === "failed" || pc.iceConnectionState === "disconnected") {
          setState("ICE " + pc.iceConnectionState, "err");
        }
      };

      pc.onconnectionstatechange = () => {
        if (!pc) return;
        $("pcPill").textContent = "PC: " + pc.connectionState;
        log(`PC state -> ${pc.connectionState} (t=${callStartedMs ? fmtDur(Date.now() - callStartedMs) : "00:00"})`, lastStatsSummary);
      };

      const remoteStream = new MediaStream();
      const audioEl = $("remoteAudio");
      audioEl.srcObject = remoteStream;
      pc.ontrack = (ev) => {
        const tracks = ev.streams?.[0]?.getAudioTracks() || [ev.track];
        for (const tr of tracks) {
          if (!remoteStream.getTracks().includes(tr)) remoteStream.addTrack(tr);
        }
        audioEl.play().catch(() => { $("btnEnableAudio").style.display = "inline-block"; });
        log("Remote audio track attached", { trackId: ev.track.id, muted: ev.track.muted });
      };

      for (const track of localStream.getAudioTracks()) {
        pc.addTrack(track, localStream);
      }

      setState("Offer...", "warn");
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      if (myGen !== callGen) { cleanupLocalMedia(); return; }

      setState("Joining...", "warn");
      const res = await api("/api/spike/start", {
        method: "POST",
        body: JSON.stringify({
          offer_sdp: pc.localDescription.sdp,
          isolated_session: $("optIsolated").checked,
          keep_gateway_open: !$("optCloseWs").checked,
          device_mode: $("optDevice").value,
          transport_mode: $("optTransport").value,
        }),
      });
      if (myGen !== callGen) {
        await api("/api/spike/end", { method: "POST" }).catch(() => {});
        cleanupLocalMedia();
        return;
      }

      activeCallId = res.call_id;
      lastSideSessionId = res.muse_session_id || null;
      if (lastSideSessionId) $("sideSessionInput").value = lastSideSessionId;
      syncSideSessionUi();
      log("JOIN OK (signaling done)", {
        call_id: res.call_id,
        isolated_session: res.isolated_session,
        muse_session_id: res.muse_session_id,
        keep_gateway_open: res.keep_gateway_open,
        transport_mode: res.transport_mode,
        offer_parsed: res.offer_parsed,
        endpoint: res.endpoint,
        reply_meta: res.reply_meta,
        answer_sdp_redacted: res.answer_sdp_redacted,
      });

      await pc.setRemoteDescription({ type: "answer", sdp: res.answer_sdp });
      if (myGen !== callGen) {
        await api("/api/spike/end", { method: "POST" }).catch(() => {});
        cleanupLocalMedia();
        return;
      }

      $("btnMute").disabled = false;
      callStartedMs = Date.now();
      clockTimer = setInterval(() => {
        $("timerPill").textContent = fmtDur(Date.now() - callStartedMs);
      }, 500);
      startStatsLoop(pc);
      setState("Connecting...", "warn");
    } catch (e) {
      log("Call start FAILED: " + e.message);
      setState("Error", "err");
      cleanupLocalMedia();
    }
  };

  async function hangUp() {
    callGen++;
    setState("Ending...", "warn");
    cleanupLocalMedia();
    try {
      const res = await api("/api/spike/end", { method: "POST" });
      activeCallId = null;
      log("Hang up / voice.end_call result", res);
      setState("Ended");
    } catch (e) {
      log("Hang up error: " + e.message);
      setState("End Error", "err");
    }
  }

  $("btnHangup").onclick = hangUp;

  $("btnHistory").onclick = async () => {
    try {
      const sid = ($("sideSessionInput").value || lastSideSessionId || "").trim();
      const q = sid ? `?session_id=${encodeURIComponent(sid)}` : "";
      const res = await api("/api/spike/history" + q);
      log("History comparison (Side vs Main)", res);
    } catch (e) {
      log("History check FAILED: " + e.message);
    }
  };

  $("btnDeleteSide").onclick = async () => {
    const sid = ($("sideSessionInput").value || lastSideSessionId || "").trim();
    if (!sid) return;
    try {
      const res = await api("/api/spike/delete-side-chat", {
        method: "POST",
        body: JSON.stringify({ session_id: sid }),
      });
      log("Deleted side chat & rechecked main chat", res);
      if (sid === lastSideSessionId) lastSideSessionId = null;
      $("sideSessionInput").value = "";
      syncSideSessionUi();
    } catch (e) {
      log("Delete side chat FAILED: " + e.message);
    }
  };

  window.addEventListener("pagehide", () => {
    if (activeCallId) {
      try {
        fetch("/api/spike/end", { method: "POST", keepalive: true, credentials: "same-origin" }).catch(() => {});
      } catch (_) {}
    }
  });

  refreshMics().catch(() => {});
})();
</script>
</body>
</html>
"""


class SpikeStartRequest(BaseModel):
    offer_sdp: str = Field(..., min_length=1, max_length=MAX_OFFER_SDP_BYTES)
    isolated_session: bool = True
    keep_gateway_open: bool = False
    device_mode: str = Field(default="app-audio", pattern="^(app-audio|omit)$")
    transport_mode: str = Field(default="udp+tcp", pattern=r"^(udp\+tcp|tcp-only)$")


class SpikeDeleteSideRequest(BaseModel):
    session_id: str | None = None


def create_spike_app(controller: SpikeController) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            try:
                controller.end_call()
            except Exception:
                pass

    app = FastAPI(title="muse-warden-voice-spike", docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def _no_store(request: Request, call_next):
        resp: Response = await call_next(request)
        if request.url.path.startswith("/api/spike"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        safe_label = (
            controller.account_label.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        return HTMLResponse(_HTML_PAGE.replace("__ACCOUNT_LABEL__", safe_label))

    @app.get("/api/spike/capabilities")
    async def capabilities() -> JSONResponse:
        try:
            data = await asyncio.to_thread(controller.check_capabilities)
            return JSONResponse(data)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=sanitize_error(str(exc))) from exc

    @app.post("/api/spike/start")
    async def start(payload: SpikeStartRequest) -> JSONResponse:
        try:
            data = await asyncio.to_thread(
                controller.start_call,
                offer_sdp=payload.offer_sdp,
                isolated_session=payload.isolated_session,
                keep_gateway_open=payload.keep_gateway_open,
                device_mode=payload.device_mode,
                transport_mode=payload.transport_mode,
            )
            return JSONResponse(data)
        except SpikeProtocolError as exc:
            raise HTTPException(status_code=400, detail=sanitize_error(str(exc))) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=sanitize_error(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=sanitize_error(str(exc))) from exc

    @app.post("/api/spike/end")
    async def end() -> JSONResponse:
        try:
            data = await asyncio.to_thread(controller.end_call)
            return JSONResponse(data)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=sanitize_error(str(exc))) from exc

    @app.get("/api/spike/history")
    async def history(session_id: str | None = None) -> JSONResponse:
        try:
            data = await asyncio.to_thread(controller.inspect_history, session_id)
            return JSONResponse(data)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=sanitize_error(str(exc))) from exc

    @app.post("/api/spike/delete-side-chat")
    async def delete_side(payload: SpikeDeleteSideRequest) -> JSONResponse:
        try:
            data = await asyncio.to_thread(controller.delete_side_chat, payload.session_id)
            return JSONResponse(data)
        except SpikeProtocolError as exc:
            raise HTTPException(status_code=400, detail=sanitize_error(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=sanitize_error(str(exc))) from exc

    return app


# ---------------------------------------------------------------------------
# Offline Self-Test Suite
# ---------------------------------------------------------------------------


def _encode_mock_join_reply(
    *,
    client_session_id: str = "123456",
    transaction_id: int = 42,
    status: int | None = 200,
    server_ufrag: str = "srvufrag1",
    vip_ip4: str = "198.51.100.20",
    vip_ip6: str = "2001:db8::20",
    accepted_ssrc: int = 321654987,
) -> str:
    hw = _CompactWriter()
    hw.struct_begin()
    hw.field(H_CLIENT_SESSION_ID, _BINARY)
    hw.string(client_session_id)
    hw.field(H_TRANSACTION_ID, _I32)
    hw.i32(transaction_id)
    if status is not None:
        hw.field(H_STATUS, _I32)
        hw.i32(status)
    hw.stop()
    hw.struct_end()

    bw = _CompactWriter()
    bw.struct_begin()
    bw.field(B_JOIN_RESPONSE, _STRUCT)
    bw.struct_begin()
    bw.field(R_SERVER_UFRAG, _BINARY)
    bw.string(server_ufrag)
    bw.field(R_VIP_IP4, _BINARY)
    bw.string(vip_ip4)
    bw.field(R_VIP_IP6, _BINARY)
    bw.string(vip_ip6)
    bw.field(R_ACCEPTED_CLIENT_AUDIO_SSRC, _I64)
    bw.i64(accepted_ssrc)
    bw.stop()
    bw.struct_end()
    bw.stop()
    bw.struct_end()
    return base64.b64encode(bytes(hw.buf) + bytes(bw.buf)).decode("ascii")


def run_selftest() -> None:
    # 1. Calling params with and without thread_id
    p_no_thread = encode_calling_params(None)
    p_with_thread = encode_calling_params("thread-abc-123")
    assert b"ecto_voice_ai" in p_no_thread
    assert b"thread-abc-123" not in p_no_thread
    assert b"thread-abc-123" in p_with_thread

    # 2. Mint DTLS identity
    ident = mint_server_identity()
    assert "BEGIN PRIVATE KEY" in ident["server_private_key"]
    assert "BEGIN CERTIFICATE" in ident["server_public_key"]
    assert len(ident["fingerprint"].split(":")) == 32

    # 3. Compact Thrift JOIN payload encode & reply parse
    join_b64 = encode_join_payload(
        "987654321",
        77,
        {
            "client_ufrag": "cufrag",
            "server_ufrag": "sufrag",
            "client_ice_pwd": "csecretpwd123456789012",
            "server_ice_pwd": "ssecretpwd123456789012",
            "server_private_key": ident["server_private_key"],
            "client_dtls_fingerprint": "sha-256 " + ident["fingerprint"],
            "server_public_key": ident["server_public_key"],
            "edgeray_vip": "198.51.100.20",
            "vip_type": "HATCH",
            "client_dtls_mode": "ACTIVE",
            "enable_dtls_in_stun": False,
            "ai_session_calling_params": p_with_thread,
            "use_case": HATCH_USE_CASE,
            "client_audio_ssrc": 321654987,
            "app_messages": {"joining_context": {"peer_id": META_AI_CALLEE, "is_meta_ai_call": True}},
        },
    )
    assert len(base64.b64decode(join_b64)) > 100

    hdr, rep = parse_join_reply(_encode_mock_join_reply())
    assert hdr["transaction_id"] == 42
    assert hdr["status"] == 200
    assert rep["server_ufrag"] == "srvufrag1"
    assert rep["vip_ip4"] == "198.51.100.20"
    assert rep["accepted_client_audio_ssrc"] == 321654987

    try:
        parse_join_reply(_encode_mock_join_reply(status=403))
        raise AssertionError("Expected status=403 to raise SpikeProtocolError")
    except SpikeProtocolError:
        pass

    # 4. Chrome-like and Firefox-like Offer SDP parsing + Answer SDP generation
    chrome_offer = "\r\n".join(
        [
            "v=0",
            "o=- 123 2 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111 103",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:abcd",
            "a=ice-pwd:supersecretclienticepassword12",
            f"a=fingerprint:sha-256 {ident['fingerprint']}",
            "a=setup:actpass",
            "a=mid:0",
            "a=sendrecv",
            "a=rtcp-mux",
            "a=rtpmap:111 opus/48000/2",
            "a=ssrc:321654987 cname:chrome",
        ]
    )
    parsed_chrome = parse_offer_sdp(chrome_offer)
    assert parsed_chrome["opus_pt"] == 111
    assert parsed_chrome["opus_pt_matches_cosmos"] is True
    assert parsed_chrome["client_audio_ssrc"] == 321654987

    firefox_offer = chrome_offer.replace("SAVPF 111 103", "SAVPF 109 9").replace(
        "a=rtpmap:111 opus/48000/2", "a=rtpmap:109 opus/48000/2"
    )
    parsed_ff = parse_offer_sdp(firefox_offer)
    assert parsed_ff["opus_pt"] == 109
    assert parsed_ff["opus_pt_matches_cosmos"] is False

    ident["server_ufrag"] = "sufrag"
    ident["server_ice_pwd"] = "serversecretpwd1234567890"
    ans = build_answer_sdp(
        parsed_chrome,
        {"host": "cosmos.example", "port": 3478, "ip4": "198.51.100.10", "ip6": None},
        rep,
        ident,
    )
    assert "m=audio 3478 UDP/TLS/RTP/SAVPF 111" in ans
    assert "198.51.100.20" in ans
    assert "198.51.100.10" not in ans
    assert "a=candidate:1 1 udp 2130706431 198.51.100.20 3478 typ host" in ans
    assert "a=candidate:2 1 tcp 2122260224 198.51.100.20 3478 typ host tcptype passive" in ans

    ans_tcp = build_answer_sdp(
        parsed_chrome,
        {"host": "cosmos.example", "port": 3478, "ip4": "198.51.100.10", "ip6": None},
        rep,
        ident,
        transport_mode="tcp-only",
    )
    assert " 1 udp " not in ans_tcp
    assert "typ host tcptype passive" in ans_tcp
    assert "a=ice-lite" in ans
    assert "a=setup:passive" in ans
    assert "typ host tcptype passive" in ans
    assert "a=ice-pwd:serversecretpwd1234567890" in ans
    assert "serversecretpwd1234567890" not in redact_sdp(ans)
    assert "a=ice-pwd:[REDACTED]" in redact_sdp(ans)

    # 5. Controller safety invariants: concurrent start blocked & foreign side-chat delete blocked
    ctrl = SpikeController(
        account_label="selftest",
        cookies="hatch_sess=dummy",
        vm_id="vm-dummy",
        proxy_url="",
        proxy_wss_mode="direct",
    )
    try:
        ctrl.delete_side_chat("foreign-session-id")
        raise AssertionError("Expected foreign delete_side_chat to be rejected")
    except SpikeProtocolError:
        pass
    ctrl._starting = True
    try:
        ctrl.start_call(offer_sdp=chrome_offer)
        raise AssertionError("Expected concurrent start_call to be rejected")
    except RuntimeError:
        pass
    finally:
        ctrl._starting = False

    print("voice_spike selftest: ALL PASSED")


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 0 Live Voice Call Spike for muse-warden")
    parser.add_argument("--selftest", action="store_true", help="Run offline protocol/SDP self-tests")
    parser.add_argument("--list-accounts", action="store_true", help="List accounts in warden.db (no secrets)")
    parser.add_argument("--account", help="Account ID in warden.db to test with")
    parser.add_argument("--cookie-env", help="Env var holding raw muse.ai cookies")
    parser.add_argument("--vm-id", default="", help="Optional VM ID override when using --cookie-env")
    parser.add_argument("--db", default="", help="Optional path to warden.db")
    parser.add_argument("--proxy-url", default="", help="Optional proxy URL override")
    parser.add_argument(
        "--proxy-wss-mode",
        default="",
        choices=["", "direct", "always", "hybrid"],
        help="Optional proxy WSS mode override",
    )
    parser.add_argument("--port", type=int, default=8765, help="Local 127.0.0.1 HTTP port (default: 8765)")
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return 0

    env_map = parse_dotenv(_REPO_ROOT / ".env")
    db_path = resolve_db_path(args.db or None, env_map)

    if args.list_accounts:
        rows = list_db_accounts(db_path)
        if not rows:
            print(f"No accounts in {db_path}")
            return 0
        for r in rows:
            print(
                f"{r['id']:12s} | status={r['status']:14s} | enabled={bool(r['enabled'])} "
                f"| vm_id={r['vm_id'] or '-':20s} | name={r['name']}"
            )
        return 0

    proxy_url = args.proxy_url or env_map.get("WARDEN_PROXY_URL") or os.environ.get("WARDEN_PROXY_URL", "")
    proxy_wss_mode = (
        args.proxy_wss_mode
        or env_map.get("WARDEN_PROXY_WSS_MODE")
        or os.environ.get("WARDEN_PROXY_WSS_MODE", "hybrid")
    )

    if args.account:
        master_key = env_map.get("WARDEN_MASTER_KEY") or os.environ.get("WARDEN_MASTER_KEY", "")
        creds = load_account_credentials(args.account, db_path, master_key)
        account_label = f"{creds['account_name']} ({creds['account_id']}, {creds['status']})"
        cookies = creds["cookies"]
        vm_id = args.vm_id or creds["vm_id"]
    elif args.cookie_env:
        raw_cookie = os.environ.get(args.cookie_env, "")
        parsed = parse_cookies(raw_cookie)
        account_label = f"env:{args.cookie_env} (fp={parsed.fingerprint})"
        cookies = parsed.cookie_header
        vm_id = args.vm_id or None
    else:
        parser.error("Provide --selftest, --list-accounts, --account <id>, or --cookie-env <VAR>.")
        return 2

    controller = SpikeController(
        account_label=account_label,
        cookies=cookies,
        vm_id=vm_id,
        proxy_url=proxy_url,
        proxy_wss_mode=proxy_wss_mode,
    )
    atexit.register(lambda: controller.end_call() if controller._active_call else None)

    app = create_spike_app(controller)
    print(f"Starting Phase 0 Voice Spike at http://127.0.0.1:{args.port}/ for {account_label}")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
