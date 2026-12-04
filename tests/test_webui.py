"""本地 Web 接口冒烟：不连 NAS 的那几条也必须有稳定形状。"""
from __future__ import annotations

import io
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from fnsync import webui


@pytest.fixture()
def server(home):
    webui.STATE["cfg"] = {"host": "127.0.0.1", "root": "/vol1/1000/SyncLab",
                          "user": "u", "nas_name": "TEST"}
    webui.STATE["data"] = None
    webui.STATE["log"] = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), webui.H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


def call(base, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data,
                                 headers={"content-type": "application/json"},
                                 method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def test_version(server):
    r = call(server, "/api/version")
    assert r["version"] == webui.VERSION


def test_update_check(server):
    r = call(server, "/api/update/check", {})
    assert r["ok"] is True and r["has_update"] is False and "更新源" in r["note"]


def test_status(server):
    r = call(server, "/api/status")
    assert r["connected"] is False and r["host"].endswith(":5667")
    assert r["version"] == webui.VERSION


def test_progress_empty(server):
    assert call(server, "/api/progress") == {"progress": {}}


def test_fs_list(server, tmp_path):
    (tmp_path / "d1").mkdir()
    r = call(server, "/api/fs/list", {"path": str(tmp_path)})
    assert r["ok"] is True and [d["name"] for d in r["dirs"]] == ["d1"]


def test_tasks_shape(server):
    r = call(server, "/api/tasks")
    assert r == {"tasks": []}


def test_tasks_add_and_remove(server):
    r = call(server, "/api/tasks/add", {"name": "t1", "local": "/tmp/t1",
                                        "remote": "/vol1/t1", "mode": "upload-only"})
    assert r["ok"] is True
    tid = r["task"]["id"]
    assert call(server, "/api/tasks")["tasks"][0]["auto_running"] is False
    assert call(server, "/api/tasks/remove", {"id": tid})["ok"] is True


def test_settings_roundtrip(server):
    r = call(server, "/api/settings/save", {"max_upload_kbps": 512})
    assert r["ok"] is True and r["settings"]["max_upload_kbps"] == 512
    assert call(server, "/api/settings")["settings"]["max_upload_kbps"] == 512


def test_unknown_api(server):
    assert call(server, "/api/nope") == {"error": "unknown api"}


def test_index_has_no_bottom_debug_bar(server):
    """回归：主界面不该再有那排调试按钮（官方界面没有）。"""
    with urllib.request.urlopen(server + "/", timeout=10) as r:
        html = r.read().decode()
    assert "立即同步</button>" not in html
    assert "调试工具" in html            # 已收进设置页折叠区


def test_demo_subcommand(monkeypatch, capsys):
    """`fnsync demo` 走真正的入口，而不是只有函数能跑。"""
    from fnsync import core
    monkeypatch.setattr("sys.argv", ["fnsync", "demo"])
    assert core.main() == 0
    out = capsys.readouterr().out
    assert "x-sign" in out and "mDNS" in out
