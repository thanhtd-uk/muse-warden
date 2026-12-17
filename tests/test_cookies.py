import json
import pytest

from muse_warden.cookies import CookieParseError, parse_cookies


def test_parse_raw_cookie_header():
    parsed = parse_cookies("Cookie: datr=abc123; hatch_sess=secret_val_1; foo=bar")
    assert "hatch_sess=secret_val_1" in parsed.cookie_header
    assert "datr=abc123" in parsed.cookie_header
    assert parsed.cookie_count == 3
    assert len(parsed.fingerprint) == 8


def test_parse_netscape_jar_with_httponly():
    jar = (
        "# Netscape HTTP Cookie File\n"
        "#HttpOnly_.muse.ai\tTRUE\t/\tTRUE\t1800000000\thatch_sess\tnetscape_token\n"
        "other.example.com\tFALSE\t/\tFALSE\t1800000000\tignored\t123\n"
        "muse.ai\tFALSE\t/\tTRUE\t1800000000\tdatr\tdatr_val\n"
    )
    parsed = parse_cookies(jar)
    assert parsed.cookie_header == "hatch_sess=netscape_token; datr=datr_val"
    assert parsed.cookie_count == 2


def test_parse_cookie_editor_json_list_and_dict():
    editor_list = json.dumps(
        [
            {"name": "hatch_sess", "value": "sess_json", "domain": ".muse.ai"},
            {"name": "other", "value": "nope", "domain": "google.com"},
            {"name": "xs", "value": "xs_val", "domain": "muse.ai"},
        ]
    )
    p1 = parse_cookies(editor_list)
    assert p1.cookie_header == "hatch_sess=sess_json; xs=xs_val"

    p2 = parse_cookies(json.dumps({"cookies": {"hatch_sess": "dict_sess", "a": "1"}}))
    assert "hatch_sess=dict_sess" in p2.cookie_header
    assert p1.fingerprint != p2.fingerprint


def test_reject_missing_hatch_sess():
    with pytest.raises(CookieParseError):
        parse_cookies("datr=only_this; foo=bar")
    with pytest.raises(CookieParseError):
        parse_cookies("hatch_sess=; datr=abc")
    with pytest.raises(CookieParseError):
        parse_cookies("   ")
    with pytest.raises(CookieParseError):
        parse_cookies("not_a_cookie")


def test_parse_bare_hatch_sess_value():
    token = "8c0d3199-ba33-474c-917c-9dd2d7f0bc30.v1%3AAqCjWJA06UiPqH0P-test_token=="
    parsed = parse_cookies(token)
    assert parsed.cookie_header == f"hatch_sess={token}"
    assert parsed.cookie_count == 1


def test_parse_extension_json_expiries_and_strip_ephemeral():
    from muse_warden.cookies import DEVICE_COOKIE, ONE_TAP_COOKIE, VML_COOKIE

    payload = json.dumps(
        {
            "cookies": {
                "hatch_sess": "sess_val",
                ONE_TAP_COOKIE: "ot_val",
                DEVICE_COOKIE: "dev_val",
                VML_COOKIE: "vml_val",
                "hatch_native_auth_csrf": "transient_csrf",
                "oauth_csrf_token": "transient_oauth",
            },
            "expires": {
                "hatch_sess": 1800000000,
                ONE_TAP_COOKIE: 1805000000,
                "hatch_native_auth_csrf": 1799000000,
            },
        }
    )
    parsed = parse_cookies(payload)
    assert parsed.has_one_tap is True
    assert parsed.has_device_cookie is True
    assert parsed.has_vml is True
    assert "hatch_native_auth_csrf" not in parsed.cookies
    assert "oauth_csrf_token" not in parsed.cookies
    assert parsed.cookies_exp == {"hatch_sess": 1800000000, ONE_TAP_COOKIE: 1805000000}

    # Cookie-Editor list captures expirationDate and Netscape jar captures column 4
    editor_list = json.dumps(
        [
            {
                "name": "hatch_sess",
                "value": "s1",
                "domain": ".muse.ai",
                "expirationDate": 1810000000.9,
            },
            {
                "name": ONE_TAP_COOKIE,
                "value": "ot1",
                "domain": "muse.ai",
                "expirationDate": 1820000000,
            },
        ]
    )
    p_ed = parse_cookies(editor_list)
    assert p_ed.has_one_tap is True
    assert p_ed.cookies_exp == {"hatch_sess": 1810000000, ONE_TAP_COOKIE: 1820000000}

    jar = "#HttpOnly_.muse.ai\tTRUE\t/\tTRUE\t1830000000\thatch_sess\ts_jar\n"
    p_jar = parse_cookies(jar)
    assert p_jar.cookies_exp == {"hatch_sess": 1830000000}


def test_apply_set_cookie_headers_wire_order_and_expires_comma():
    from muse_warden.cookies import ONE_TAP_COOKIE, apply_set_cookie_headers

    now = 1_800_000_000
    ck = {"hatch_sess": "old_sess", "datr": "d1"}
    ce: dict[str, int] = {}

    changed = apply_set_cookie_headers(
        ck,
        ce,
        [
            "hatch_sess=; Max-Age=0; Path=/; Domain=.muse.ai; HttpOnly; Secure",
            "hatch_sess=new_sess.v1%3Aabc==; Max-Age=2592000; Path=/; HttpOnly; Secure",
            f"{ONE_TAP_COOKIE}=ot_new; Expires=Thu, 17 Mar 2028 12:00:00 GMT; Path=/; SameSite=Strict; HttpOnly; Secure",
            "hatch_native_auth_csrf=ephemeral_tok; Max-Age=600; Path=/",
            "other_site=ignored; Domain=.example.com; Max-Age=3600",
        ],
        ignore_deletions=False,
        allow_ephemeral=False,
        now_ts=now,
    )
    assert changed is True
    assert ck["hatch_sess"] == "new_sess.v1%3Aabc=="
    assert ck[ONE_TAP_COOKIE] == "ot_new"
    assert ck["datr"] == "d1"
    assert "hatch_native_auth_csrf" not in ck
    assert "other_site" not in ck
    assert ce["hatch_sess"] == now + 2592000
    assert ce[ONE_TAP_COOKIE] > now

    # With ignore_deletions=True, a standalone clearing header must not wipe hatch_sess
    changed2 = apply_set_cookie_headers(
        ck,
        ce,
        ["hatch_sess=; Max-Age=0; Path=/; Domain=.muse.ai"],
        ignore_deletions=True,
        now_ts=now,
    )
    assert changed2 is False
    assert ck["hatch_sess"] == "new_sess.v1%3Aabc=="


def test_needs_one_tap_renewal_thresholds_and_redaction():
    from muse_warden.cookies import DEVICE_COOKIE, ONE_TAP_COOKIE, needs_one_tap_renewal
    from muse_warden.crypto import sanitize_error

    now = 1_900_000_000
    ck = {"hatch_sess": "s1", ONE_TAP_COOKIE: "ot1", DEVICE_COOKIE: "d1"}
    ce = {
        "hatch_sess": now + 28 * 86400,
        DEVICE_COOKIE: now + 28 * 86400,
        ONE_TAP_COOKIE: now + 80 * 86400,
    }
    assert needs_one_tap_renewal(ck, ce, last_mint_at=now - 2 * 86400, now=now) is False
    # 5-day (120h) age trigger fires even when browser cookie Max-Age is still 25d away
    assert needs_one_tap_renewal(ck, ce, last_mint_at=now - 5 * 86400, now=now) is True
    # <15d hatch_sess trigger
    assert needs_one_tap_renewal(ck, {**ce, "hatch_sess": now + 14 * 86400}, now=now) is True
    # <15d device trigger
    assert needs_one_tap_renewal(ck, {**ce, DEVICE_COOKIE: now + 10 * 86400}, now=now) is True
    # <30d one-tap trigger
    assert needs_one_tap_renewal(ck, {**ce, ONE_TAP_COOKIE: now + 20 * 86400}, now=now) is True
    # Expired or missing one-tap -> False
    assert needs_one_tap_renewal(ck, {**ce, ONE_TAP_COOKIE: now - 5}, now=now) is False
    assert needs_one_tap_renewal({"hatch_sess": "s1"}, ce, last_mint_at=now - 10 * 86400, now=now) is False

    redacted = sanitize_error(
        "err __Host-hatch_one_tap=secret_ot hatch_native_auth_device=secret_dev x-hatch-csrf-token: secret_csrf"
    )
    assert "secret_ot" not in redacted
    assert "secret_dev" not in redacted
    assert "secret_csrf" not in redacted


def test_split_labeled_cookie_input_and_labeled_parse_cookies():
    from muse_warden.cookies import ONE_TAP_COOKIE, split_labeled_cookie_input

    ext_json = json.dumps(
        {
            "cookies": {"hatch_sess": "s_lbl", ONE_TAP_COOKIE: "ot_lbl"},
            "expires": {"hatch_sess": 1850000000},
        }
    )
    lbl, body = split_labeled_cookie_input(f"grko15 | {ext_json}")
    assert lbl == "grko15"
    assert body == ext_json

    parsed = parse_cookies(f"grko15 | {ext_json}")
    assert parsed.cookies["hatch_sess"] == "s_lbl"
    assert parsed.has_one_tap is True
    assert parsed.cookies_exp == {"hatch_sess": 1850000000}

    # Cookie values containing '|' must NOT be mis-split as a label
    raw_hdr = "Cookie: foo=bar|baz; hatch_sess=s_pipe"
    lbl2, body2 = split_labeled_cookie_input(raw_hdr)
    assert lbl2 is None
    assert body2 == raw_hdr
    assert parse_cookies(raw_hdr).cookies["hatch_sess"] == "s_pipe"
