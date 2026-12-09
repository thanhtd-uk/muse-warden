import base64

import pytest

from muse_warden.voice_protocol import (
    HATCH_USE_CASE,
    META_AI_CALLEE,
    VoiceProtocolError,
    _CompactWriter,
    build_answer_sdp,
    build_join_body,
    encode_calling_params,
    encode_join_payload,
    mint_server_identity,
    parse_join_reply,
    parse_offer_sdp,
    redact_sdp,
)


def _mock_join_reply_b64(
    *,
    client_session_id: str = "123456",
    transaction_id: int | None = 42,
    status: int | None = 200,
    server_ufrag: str = "srvufrag1/23",
    vip_ip4: str = "57.145.19.131",
    vip_ip6: str = "2a03:2880:f389:183:face:b00c:0:d65",
    accepted_ssrc: int = 3480338273,
) -> str:
    hw = _CompactWriter()
    hw.struct_begin()
    hw.field(1, 8)
    hw.string(client_session_id)
    if transaction_id is not None:
        hw.field(3, 5)
        hw.i32(transaction_id)
    if status is not None:
        hw.field(4, 5)
        hw.i32(status)
    hw.stop()
    hw.struct_end()

    bw = _CompactWriter()
    bw.struct_begin()
    bw.field(2, 12)
    bw.struct_begin()
    bw.field(1, 8)
    bw.string(server_ufrag)
    bw.field(2, 8)
    bw.string(vip_ip4)
    bw.field(3, 8)
    bw.string(vip_ip6)
    bw.field(5, 6)
    bw.i64(accepted_ssrc)
    bw.stop()
    bw.struct_end()
    bw.stop()
    hw_bytes = bytes(hw.buf)
    bw_bytes = bytes(bw.buf)
    return base64.b64encode(hw_bytes + bw_bytes).decode("ascii")


def _sample_offer_sdp(
    *,
    fp: str,
    opus_pt: int = 111,
    setup: str = "actpass",
    include_ssrc: bool = True,
    session_level_ice: bool = False,
) -> str:
    ice_lines = [
        "a=ice-ufrag:cufrag12",
        "a=ice-pwd:clientsecreticepassword1234",
        f"a=fingerprint:sha-256 {fp}",
    ]
    lines = [
        "v=0",
        "o=- 1 2 IN IP4 127.0.0.1",
        "s=-",
        "t=0 0",
        "a=group:BUNDLE 0",
        *(ice_lines if session_level_ice else []),
        f"m=audio 9 UDP/TLS/RTP/SAVPF {opus_pt} 103",
        "c=IN IP4 0.0.0.0",
        *([] if session_level_ice else ice_lines),
        f"a=setup:{setup}",
        "a=mid:0",
        "a=sendrecv",
        "a=rtcp-mux",
        f"a=rtpmap:{opus_pt} opus/48000/2",
    ]
    if include_ssrc:
        lines.append("a=ssrc:3480338273 cname:browser")
    return "\r\n".join(lines) + "\r\n"


def test_compact_thrift_calling_params_and_join_reply_roundtrip():
    without_thread = encode_calling_params(None)
    with_thread = encode_calling_params("side-thread-99")
    assert b"ecto_voice_ai" in without_thread
    assert b"side-thread-99" not in without_thread
    assert b"side-thread-99" in with_thread

    ident = mint_server_identity()
    payload_b64 = encode_join_payload(
        "987654321",
        77,
        {
            "client_ufrag": "cufrag",
            "server_ufrag": "sufrag",
            "client_ice_pwd": "csecretpwd123456789012",
            "server_ice_pwd": "ssecretpwd123456789012",
            "server_private_key": ident["server_private_key"],
            "client_dtls_fingerprint": f"sha-256 {ident['fingerprint']}",
            "server_public_key": ident["server_public_key"],
            "edgeray_vip": "57.145.11.131",
            "vip_type": "META_AI",
            "client_dtls_mode": "ACTIVE",
            "enable_dtls_in_stun": False,
            "ai_session_calling_params": with_thread,
            "use_case": HATCH_USE_CASE,
            "client_audio_ssrc": 3480338273,
            "app_messages": {"joining_context": {"peer_id": META_AI_CALLEE, "is_meta_ai_call": True}},
        },
    )
    assert len(base64.b64decode(payload_b64)) > 100

    hdr, rep = parse_join_reply(_mock_join_reply_b64())
    assert hdr["transaction_id"] == 42
    assert hdr["status"] == 200
    assert rep["server_ufrag"] == "srvufrag1/23"
    assert rep["vip_ip4"] == "57.145.19.131"
    assert rep["accepted_client_audio_ssrc"] == 3480338273

    with pytest.raises(VoiceProtocolError, match="status=403"):
        parse_join_reply(_mock_join_reply_b64(status=403))

    with pytest.raises(VoiceProtocolError, match="transaction_id"):
        parse_join_reply(_mock_join_reply_b64(transaction_id=None))

    with pytest.raises(VoiceProtocolError):
        parse_join_reply("not!valid!b64")

    with pytest.raises(VoiceProtocolError):
        parse_join_reply(base64.b64encode(b"\x1c").decode("ascii"))


def test_mint_server_identity_and_offer_sdp_parsing():
    ident = mint_server_identity()
    assert "BEGIN PRIVATE KEY" in ident["server_private_key"]
    assert "BEGIN CERTIFICATE" in ident["server_public_key"]
    parts = ident["fingerprint"].split(":")
    assert len(parts) == 32
    assert all(len(p) == 2 for p in parts)

    chrome = parse_offer_sdp(_sample_offer_sdp(fp=ident["fingerprint"], opus_pt=111))
    assert chrome["opus_pt"] == 111
    assert chrome["opus_pt_matches_cosmos"] is True
    assert chrome["profile"] == "UDP/TLS/RTP/SAVPF"
    assert chrome["client_audio_ssrc"] == 3480338273

    firefox = parse_offer_sdp(
        _sample_offer_sdp(fp=ident["fingerprint"], opus_pt=109, session_level_ice=True)
    )
    assert firefox["opus_pt"] == 109
    assert firefox["opus_pt_matches_cosmos"] is False
    assert firefox["client_ufrag"] == "cufrag12"

    with pytest.raises(VoiceProtocolError, match="audio ssrc"):
        parse_offer_sdp(_sample_offer_sdp(fp=ident["fingerprint"], include_ssrc=False))

    with pytest.raises(VoiceProtocolError, match="setup:passive"):
        parse_offer_sdp(_sample_offer_sdp(fp=ident["fingerprint"], setup="passive"))

    with pytest.raises(VoiceProtocolError, match="32 KB"):
        parse_offer_sdp("v=0\r\n" + ("a=x:1\r\n" * 6000))


def test_answer_sdp_prefers_reply_vips_and_join_body_prefers_ip4():
    ident = mint_server_identity()
    ident["server_ufrag"] = "fallbackufrag"
    ident["server_ice_pwd"] = "serversecretpwd1234567890"
    offer = parse_offer_sdp(_sample_offer_sdp(fp=ident["fingerprint"]))

    endpoint = {
        "host": "meta-ai-realtime.facebook.com",
        "port": 3478,
        "vip_type": "META_AI",
        "ip4": "57.145.11.131",
        "ip6": "2a03:2880:f385:183:face:b00c:0:d65",
    }
    reply = {
        "server_ufrag": "updatedufrag/35",
        "vip_ip4": "57.145.19.131",
        "vip_ip6": "2a03:2880:f389:183:face:b00c:0:d65",
    }

    ans_udp = build_answer_sdp(offer, endpoint, reply, ident, transport_mode="udp+tcp")
    assert "m=audio 3478 UDP/TLS/RTP/SAVPF 111" in ans_udp
    assert "a=ice-ufrag:updatedufrag/35" in ans_udp
    assert "57.145.19.131" in ans_udp
    assert "57.145.11.131" not in ans_udp
    assert "a=candidate:1 1 udp 2130706431 57.145.19.131 3478 typ host" in ans_udp
    assert "a=candidate:2 1 tcp 2122260224 57.145.19.131 3478 typ host tcptype passive" in ans_udp
    assert "serversecretpwd1234567890" in ans_udp
    assert "serversecretpwd1234567890" not in redact_sdp(ans_udp)
    assert "a=ice-pwd:[REDACTED]" in redact_sdp(ans_udp)

    ans_tcp = build_answer_sdp(offer, endpoint, reply, ident, transport_mode="tcp-only")
    assert " 1 udp " not in ans_tcp
    assert "typ host tcptype passive" in ans_tcp

    join_body = build_join_body(
        offer,
        endpoint,
        ident,
        call_id="call-uuid-1",
        client_session_id="123456789",
        transaction_id=9,
        thread_id="side-sess-7",
        device="app-audio",
    )
    assert join_body["device"] == "app-audio"
    assert join_body["thread_id"] == "side-sess-7"
    assert join_body["enable_media_to_cosmos"] is True
    raw_join = base64.b64decode(join_body["payload_b64"])
    assert b"57.145.11.131" in raw_join
    assert b"side-sess-7" in raw_join
