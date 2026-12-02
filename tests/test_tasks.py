"""任务与设置持久化：名称校验、白名单更新、设置合并。"""
from __future__ import annotations

import json
import os

import pytest

from fnsync import tasks


def test_name_validation(home):
    t = tasks.add("lab1", "/tmp/a", "/vol1/a")
    assert t["name"] == "lab1" and t["enabled"] is True and t["auto"] is False

    with pytest.raises(tasks.TaskError, match="任务名称不能为空"):
        tasks.add("   ", "/tmp/b", "/vol1/b")
    with pytest.raises(tasks.TaskError, match="超过上限"):
        tasks.add("x" * 33, "/tmp/c", "/vol1/c")
    with pytest.raises(tasks.TaskError, match="任务已存在"):
        tasks.add("lab1", "/tmp/d", "/vol1/d")


def test_update_whitelist(home):
    t = tasks.add("lab1", "/tmp/a", "/vol1/a")
    got = tasks.update(t["id"], auto=True, rules={"min_size": 1024}, on_demand=True)
    assert got["auto"] is True and got["rules"] == {"min_size": 1024} and got["on_demand"] is True
    # 不在白名单里的字段要被静默丢弃
    got = tasks.update(t["id"], nope=1, auto=False)
    assert "nope" not in got and got["auto"] is False


def test_update_unknown_id(home):
    assert tasks.update("nope", auto=True) is None


def test_remove(home):
    t = tasks.add("lab1", "/tmp/a", "/vol1/a")
    assert tasks.remove(t["id"]) is True
    assert tasks.remove(t["id"]) is False
    assert tasks.load() == []


def test_log_roundtrip(home):
    tasks.log("t1", "第一行")
    tasks.log("t1", "第二行")
    lines = tasks.read_log("t1", 10)
    assert len(lines) == 2 and "第一行" in lines[0]
    assert tasks.read_log("nope") == []


def test_settings_merge(home):
    s = tasks.load_settings()
    assert s["autostart"] is True and s["log_max_count_wan"] == 100
    s2 = tasks.save_settings({"max_upload_kbps": 2048, "unknown_field": 1})
    assert s2["max_upload_kbps"] == 2048 and "unknown_field" not in s2
    # 落盘后能读回来
    assert json.load(open(tasks.SETTINGS))["max_upload_kbps"] == 2048
    assert tasks.load_settings()["max_upload_kbps"] == 2048


def test_save_is_atomic(home):
    tasks.add("lab1", "/tmp/a", "/vol1/a")
    assert not os.path.exists(tasks.TASKS + ".tmp")
    assert json.load(open(tasks.TASKS))["tasks"][0]["name"] == "lab1"
