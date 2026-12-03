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
