"""公共夹具：临时 HOME，避免测试写到真实的 ~/.lnxsync。

`tasks.py` 的路径是模块级算出来的，所以改 HOME 之后再改模块属性才有效。
"""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture()
def home(tmp_path, monkeypatch):
    """把 tasks/limits/identity 的落盘位置都重定向到 tmp_path。"""
    from fnsync import core, limits, tasks

    base = tmp_path / ".lnxsync"
    monkeypatch.setattr(tasks, "BASE", str(base))
    monkeypatch.setattr(tasks, "TASKS", str(base / "tasks.json"))
    monkeypatch.setattr(tasks, "LOGDIR", str(base / "logs"))
    monkeypatch.setattr(tasks, "SETTINGS", str(base / "settings.json"))
    monkeypatch.setattr(core, "IDENTITY", str(base / "client.json"))
    monkeypatch.setattr(limits, "_LAST_PRUNE", 0.0)
    base.mkdir(parents=True, exist_ok=True)
    return base
