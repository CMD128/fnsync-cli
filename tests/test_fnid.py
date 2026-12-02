"""FN ID 解析：签名公式、错误码映射、地址切分。不联网（urlopen 打桩）。"""
from __future__ import annotations

import hashlib
import io
import json

import pytest

from fnsync import fnid


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch(monkeypatch, payload, captured=None):
    def fake(req, context=None, timeout=None):
        if captured is not None:
            captured.append(req)
        return _Resp(json.dumps(payload).encode())
    monkeypatch.setattr(fnid.urllib.request, "urlopen", fake)


def test_make_sign_shape():
    s = fnid.make_sign('{"fnId":"abc"}', "123456", 1700000000000)
    assert len(s) == 32 and all(c in "0123456789abcdef" for c in s)
    # 手工按文档公式复算一遍
    inner = hashlib.md5(b'{"fnId":"abc"}').hexdigest()
    want = hashlib.md5(
        f"{fnid.PREFIX}_{fnid.PATH}_123456_1700000000000_{inner}_{fnid.API_KEY}".encode()
    ).hexdigest()
    assert s == want


def test_resolve_ok(monkeypatch):
    _patch(monkeypatch, {"code": 0, "data": {"fn": ["demo-abc.fnos.net:443"]}})
    r = fnid.resolve("demo")
    assert r["host"] == "demo-abc.fnos.net" and r["port"] == 443
    assert r["address"] == "demo-abc.fnos.net:443"


def test_resolve_without_port(monkeypatch):
    _patch(monkeypatch, {"code": 0, "data": {"fn": ["demo-abc.fnos.net"]}})
    assert fnid.resolve("demo")["port"] == 443


def test_bad_sign(monkeypatch):
    _patch(monkeypatch, {"code": fnid.CODE_BAD_SIGN, "msg": "invalid sign"})
    with pytest.raises(fnid.FnidError, match="签名"):
        fnid.resolve("demo")


def test_not_found_stops_after_first_domain(monkeypatch):
    """ID 不存在就别再问第二个域名了（省一次请求）。"""
    seen = []
    _patch(monkeypatch, {"code": fnid.CODE_NOT_FOUND, "msg": "Not Found Error"}, seen)
    with pytest.raises(fnid.FnidError) as ei:
        fnid.resolve("nope", domains=("a.test", "b.test"))
    assert ei.value.code == fnid.CODE_NOT_FOUND
    assert len(seen) == 1


def test_network_error_tries_next_domain(monkeypatch):
    calls = {"n": 0}

    def fake(req, context=None, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("boom")
        return _Resp(json.dumps({"code": 0, "data": {"fn": ["ok:443"]}}).encode())

    monkeypatch.setattr(fnid.urllib.request, "urlopen", fake)
    r = fnid.resolve("demo", domains=("a.test", "b.test"))
    assert r["domain"] == "b.test" and calls["n"] == 2


def test_request_headers(monkeypatch):
    seen = []
    _patch(monkeypatch, {"code": 0, "data": {"fn": ["h:443"]}}, seen)
    fnid.resolve("demo")
    req = seen[0]
    authx = req.get_header("Authx")
    assert authx.startswith("nonce=") and "&timestamp=" in authx and "&sign=" in authx
    assert json.loads(req.data.decode()) == {"fnId": "demo"}


def test_empty_fnid():
    with pytest.raises(fnid.FnidError):
        fnid.resolve("  ")
