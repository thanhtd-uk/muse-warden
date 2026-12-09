"""Pure-Python Cosmos WebRTC voice signaling codec (Compact Thrift + JSEP SDP + DTLS cert)."""

from __future__ import annotations

import base64
import datetime as dt
import json
import re
import socket
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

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


class VoiceProtocolError(ValueError):
    """Raised when Cosmos voice signaling, Thrift payload, or SDP is invalid."""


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
            raise VoiceProtocolError("Truncated Thrift JOIN reply")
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
        raise VoiceProtocolError("Thrift varint overflow")

    def zigzag(self) -> int:
        n = self.varint()
        return (n >> 1) ^ -(n & 1)

    def binary(self) -> bytes:
        n = self.varint()
        if n < 0 or self.pos + n > len(self.data):
            raise VoiceProtocolError("Truncated Thrift binary field")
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
                raise VoiceProtocolError("Truncated Thrift double")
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
            raise VoiceProtocolError(f"Unsupported Thrift type {ftype}")


def encode_calling_params(thread_id: str | None = None) -> bytes:
    """Encode AI_SESSION_CALLING_PARAMS (field 16), including optional side-chat thread_id."""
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
        raise VoiceProtocolError("Invalid base64 in JOIN reply") from exc
    if len(data) > MAX_JOIN_REPLY_BYTES:
        raise VoiceProtocolError("JOIN reply exceeds size limit")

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
        raise VoiceProtocolError("JOIN reply missing transaction_id")
    if isinstance(header["status"], int) and header["status"] != 200:
        raise VoiceProtocolError(f"JOIN refused by server (status={header['status']})")
    return header, reply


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
    """Validate and extract active peer parameters from a browser WebRTC Offer SDP."""
    if not isinstance(sdp, str) or not sdp.strip():
        raise VoiceProtocolError("Offer SDP must be non-empty.")
    if len(sdp.encode("utf-8")) > MAX_OFFER_SDP_BYTES:
        raise VoiceProtocolError("Offer SDP exceeds 32 KB limit.")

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
        raise VoiceProtocolError(f"Expected exactly 1 m=audio section, found {len(audio_sections)}.")
    if len(media_sections) != 1:
        raise VoiceProtocolError("Offer SDP must contain audio only.")

    audio = audio_sections[0]
    m_parts = audio[0].split()
    if len(m_parts) < 4:
        raise VoiceProtocolError("Malformed m=audio line in Offer SDP.")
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
        raise VoiceProtocolError(f"Offer a=setup:{setup} cannot take active DTLS role.")

    has_bundle = any(ln.startswith("a=group:BUNDLE ") for ln in session_lines)

    direction = "sendrecv"
    for ln in audio[1:]:
        if ln in ("a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"):
            direction = ln[2:]
            break
    if direction != "sendrecv":
        raise VoiceProtocolError(f"Audio direction must be sendrecv, got {direction}.")

    opus_pt: int | None = None
    for ln in audio[1:]:
        m = re.match(r"^a=rtpmap:(\d+)\s+opus/48000(?:/2)?\b", ln, re.IGNORECASE)
        if m and m.group(1) in fmts:
            opus_pt = int(m.group(1))
            break
    if opus_pt is None:
        raise VoiceProtocolError("Offer SDP does not advertise opus/48000 audio codec.")

    ssrc: int | None = None
    for ln in audio[1:]:
        m = re.match(r"^a=ssrc:(\d+)\b", ln)
        if m:
            val = int(m.group(1))
            if 0 < val <= 0xFFFFFFFF:
                ssrc = val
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
        raise VoiceProtocolError("Offer SDP missing: " + ", ".join(missing))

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


def resolve_endpoint_hosts(endpoint: dict[str, Any], reply: dict[str, Any]) -> list[str]:
    """Return candidate IPs preferring JOIN_RESPONSE updated VIPs over initial endpoint VIPs."""
    hosts: list[str] = []
    for cand in (
        reply.get("vip_ip4") or endpoint.get("ip4"),
        reply.get("vip_ip6") or endpoint.get("ip6"),
    ):
        if cand and str(cand) not in hosts:
            hosts.append(str(cand))
    if hosts:
        return hosts
    port = int(endpoint.get("port") or 3478)
    try:
        infos = socket.getaddrinfo(endpoint["host"], port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise VoiceProtocolError(f"Could not resolve media endpoint host: {exc}") from exc
    for info in infos:
        addr = info[4][0]
        if addr not in hosts:
            hosts.append(addr)
    if not hosts:
        raise VoiceProtocolError("No IP addresses found for media endpoint.")
    return hosts


def build_answer_sdp(
    offer_info: dict[str, Any],
    endpoint: dict[str, Any],
    reply: dict[str, Any],
    server_identity: dict[str, str],
    *,
    transport_mode: str = "udp+tcp",
) -> str:
    """Synthesize JSEP-compatible Answer SDP for Cosmos ICE-lite (UDP primary + TCP fallback)."""
    if transport_mode not in ("udp+tcp", "tcp-only"):
        raise VoiceProtocolError(f"Unsupported transport_mode: {transport_mode!r}")

    fingerprint = server_identity["fingerprint"]
    ufrag = reply.get("server_ufrag") or server_identity["server_ufrag"]
    port = int(endpoint.get("port") or 3478)
    hosts = resolve_endpoint_hosts(endpoint, reply)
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
            lines.append(f"a=candidate:{cand_id} 1 udp {udp_prio} {host} {port} typ host")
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


def build_join_body(
    offer_info: dict[str, Any],
    endpoint: dict[str, Any],
    server_identity: dict[str, str],
    *,
    call_id: str,
    client_session_id: str,
    transaction_id: int,
    thread_id: str | None = None,
    device: str | None = "app-audio",
) -> dict[str, Any]:
    """Build the JSON request body for `voice.calls.join`."""
    edgeray_vip = endpoint.get("ip4") or endpoint.get("ip6") or endpoint["host"]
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
        "vip_type": endpoint.get("vip_type") or "UNKNOWN",
        "use_case": HATCH_USE_CASE,
        "ai_session_calling_params": encode_calling_params(thread_id),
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
    body: dict[str, Any] = {
        "call_id": call_id,
        "call_media_type": "audio",
        "enable_media_to_cosmos": True,
        "payload_b64": payload_b64,
    }
    if device:
        body["device"] = device
    if thread_id:
        body["thread_id"] = thread_id
    return body


def redact_sdp(sdp: str) -> str:
    """Redact ICE passwords before logging or returning diagnostic SDP text."""
    return re.sub(r"(?m)^(a=ice-pwd:).*$", r"\1[REDACTED]", sdp or "")
