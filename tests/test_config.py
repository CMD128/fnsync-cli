"""连接配置：命令行 > config.json > 保存的设置；端口进 Session。"""
from __future__ import annotations

import argparse
import json

from fnsync import core, tasks


def ns(**kw):
    base = dict(config=None, host=None, user=None, password=None, root=None, connid=None,
                login_port=None, http_port=None, data_port=None)
    base.update(kw)
    return argparse.Namespace(**base)


def test_cli_wins_over_saved(home):
    tasks.save_settings({"connection": {"host": "192.168.1.1", "login_port": 6000,
                                        "http_port": 7443, "data_port": 6667}})
    cfg = core.load_cfg(ns())
    assert cfg["host"] == "192.168.1.1" and cfg["login_port"] == 6000

    cfg = core.load_cfg(ns(host="192.168.1.10", login_port=5666))
    assert cfg["host"] == "192.168.1.10" and cfg["login_port"] == 5666
    assert cfg["http_port"] == 7443            # 没在命令行给的沿用保存值


def test_config_file_wins_over_saved(home, tmp_path):
    tasks.save_settings({"connection": {"host": "192.168.1.1"}})
    p = tmp_path / "cfg.json"
    p.write_text(json.dumps({"host": "172.16.0.9", "user": "u", "password": "p"}))
    cfg = core.load_cfg(ns(config=str(p)))
    assert cfg["host"] == "172.16.0.9"


def test_session_ports():
    s = core.Session("nas", b"k" * 32, "tok", "1", "/vol1/x", http_port=7443, data_port=6667)
    assert s.http_port == 7443 and s.endpoint == ("nas", 6667)
    s2 = core.Session("nas", b"k" * 32, "tok", "1", "/vol1/x")
    assert s2.http_port == 443 and s2.endpoint == ("nas", 5667)


def test_fnid_fills_ports(home, monkeypatch):
    """配了 FN ID 且没给 host 时，connect 会用中继地址并统一端口。"""
    from fnsync import core as c

    monkeypatch.setattr("fnsync.fnid.resolve",
                        lambda fnid, *a, **k: {"host": "relay.fnos.net", "port": 443,
                                               "address": "relay.fnos.net:443"})
    seen = {}

    def fake_login(host, user, password, port=5666):
        seen["login"] = (host, port)
        return {"token": "t", "uid": 1}

    def fake_handshake(host, sid, connid, port=5667):
        seen["ws"] = (host, port)
        return b"k" * 32, type("W", (), {"close": lambda self: None})()

    monkeypatch.setattr(c, "login", fake_login)
    monkeypatch.setattr(c, "handshake", fake_handshake)
    d, ws = c.connect({"fnid": "demo", "user": "u", "password": "p", "root": "/vol1/x"})
    assert seen["login"] == ("relay.fnos.net", 443)
    assert seen["ws"] == ("relay.fnos.net", 443)
    assert d.http_port == 443 and d.endpoint == ("relay.fnos.net", 443)


def test_concurrency_clamped(home):
    from fnsync import sync_core
    tasks.save_settings({"concurrency": 8})
    assert sync_core._concurrency() == 8
    tasks.save_settings({"concurrency": 99})
    assert sync_core._concurrency() == 8
    tasks.save_settings({"concurrency": 0})
    assert sync_core._concurrency() == 4      # 0 走默认
    tasks.save_settings({"concurrency": 1})
    assert sync_core._concurrency() == 1
