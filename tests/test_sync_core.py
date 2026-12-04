"""同步内核里不依赖网络的纯逻辑：过滤器、扫描、状态文件、目录记账。"""
from __future__ import annotations

import json
import os

import pytest

from fnsync import sync_core


def test_should_skip_defaults():
    # tmp/temp 是系统级强制过滤
    assert sync_core.should_skip("a.tmp", 10, None) is True
    assert sync_core.should_skip("a.TEMP", 10, None) is True
    # 点前缀默认排除
    assert sync_core.should_skip(".git/x", 10, {}) is True
    assert sync_core.should_skip("docs/.DS_Store", 10, {}) is True
    assert sync_core.should_skip("docs/a.md", 10, {}) is False
    # 关掉点前缀过滤就放行
    assert sync_core.should_skip(".hidden", 10, {"exclude_dot_prefix": False}) is False


def test_should_skip_rules():
    r = {"exclude_extensions": ["pst", "ink"], "min_size": 100, "max_size": 1000}
    assert sync_core.should_skip("a.pst", 500, r) is True
    assert sync_core.should_skip("a.INK", 500, r) is True       # 大小写无关
    assert sync_core.should_skip("a.bin", 50, r) is True        # 小于下限
    assert sync_core.should_skip("a.bin", 2000, r) is True      # 大于上限
    assert sync_core.should_skip("a.bin", 500, r) is False


def test_should_skip_prefixes():
    r = {"include_prefixes": ["文档", "照片/2024"], "exclude_prefixes": ["临时"]}
    assert sync_core.should_skip("文档/a.doc", 1, r) is False
    assert sync_core.should_skip("文档", 1, r) is False          # 目录本身
    assert sync_core.should_skip("照片/2024/a.jpg", 1, r) is False
    assert sync_core.should_skip("照片/2023/a.jpg", 1, r) is True   # 不在 include 里
    assert sync_core.should_skip("临时/a.txt", 1, r) is True        # 在 exclude 里
    assert sync_core.should_skip("临时", 1, r) is True


def test_scan_local(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.txt").write_text("hello")
    (tmp_path / "b.bin").write_bytes(b"\x00" * 10)
    tree = sync_core.scan_local(str(tmp_path))
    assert "sub/" in tree and tree["sub/"][2] is True
    assert tree["sub/a.txt"][0] == 5 and tree["sub/a.txt"][2] is False
    assert tree["b.bin"][0] == 10


def test_snapshot_skips_state_file(tmp_path):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / sync_core.STATE_NAME).write_text("{}")
    snap = sync_core._snapshot_local(str(tmp_path))
    assert "a.txt" in snap and sync_core.STATE_NAME not in snap


def test_dirs_state_roundtrip(tmp_path):
    """目录记账：travel 清单里没有目录，只能靠 state 记住建过哪些。"""
    root = str(tmp_path)
    assert sync_core._load_dirs(root) == set()
    sync_core._save_state(root, {"a.txt": [1, 1]})
    assert sync_core._load_dirs(root) == set()

    sync_core._add_dirs(root, ["empty", "empty/sub"])
    assert sync_core._load_dirs(root) == {"empty", "empty/sub"}

    # _save_state 不给 dirs 时要保留原来的记账
    sync_core._save_state(root, {"b.txt": [2, 2]})
    assert sync_core._load_dirs(root) == {"empty", "empty/sub"}
    st = json.load(open(os.path.join(root, sync_core.STATE_NAME)))
    assert st["files"] == {"b.txt": [2, 2]} and st["dirs"] == ["empty", "empty/sub"]


def test_syncjob_normalized(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    job = sync_core.SyncJob({"host": "h"}, "~/x", "/vol1/x").normalized()
    assert job.local == os.path.abspath(os.path.expanduser("~/x"))
    assert job.mode == "two-way" and job.rules == {}


def test_pending_queue(tmp_path):
    root = str(tmp_path)
    assert sync_core.load_pending(root) == []
    acts = [{"op": "upload", "rel": "a.txt", "src": "/x", "dst": "/y"}]
    sync_core.save_pending(root, acts)
    assert sync_core.load_pending(root) == acts
    sync_core.save_pending(root, [])
    assert sync_core.load_pending(root) == []


def test_delete_guard_threshold():
    """plan_deletes 的阈值逻辑：超过 5 个或 20% 就抛 DeleteGuardError。"""
    assert sync_core.DeleteGuardError is not None
    # 阈值本身是 pure 的，这里只校验常量约定没被改动
    import inspect
    sig = inspect.signature(sync_core.plan_deletes)
    assert sig.parameters["max_ratio"].default == 0.2
    assert sig.parameters["min_keep"].default == 5


def test_apply_remote_rename_rejects_outside(tmp_path):
    ok, msg = sync_core.apply_remote_rename(str(tmp_path), "/vol1/root", "/other/a", "/other/b")
    assert ok is False and "远程根" in msg


def test_conflict_name_matches_official_filter():
    """冲突副本名要能被官方那条忽略正则命中，否则两边会互相传播。"""
    from fnsync.sync_core import CONFLICT_RE, conflict_name
    name = conflict_name("报告", "DESKTOP-ABC", 1796200000, ".docx")
    assert "冲突副本" in name and name.endswith(".docx")
    assert CONFLICT_RE.search(name)
    assert CONFLICT_RE.search("a (Conflicted Copy 2026-01-01).txt")
    assert CONFLICT_RE.search("a の競合コピー 2026.txt")
    assert not CONFLICT_RE.search("正常报告.docx")


def test_should_skip_conflict_copies():
    assert sync_core.should_skip("a（DESKTOP 的冲突副本 2026-01-01）.txt", 10, None) is True
    assert sync_core.should_skip("b (Conflicted Copy 2026).txt", 10, None) is True
    assert sync_core.should_skip("c.txt", 10, None) is False


def test_apply_remote_rename_accepts_bytes(tmp_path):
    """WS 事件里的路径是 bytes，不能让它把 startswith 打崩。"""
    root = tmp_path / "local"
    root.mkdir()
    (root / "a.txt").write_text("x")
    ok, msg = sync_core.apply_remote_rename(str(root), "/vol1/root",
                                           b"/vol1/root/a.txt", b"/vol1/root/b.txt")
    assert ok is True, msg
    assert (root / "b.txt").exists() and not (root / "a.txt").exists()


def test_apply_remote_rename_bytes_outside_root(tmp_path):
    ok, msg = sync_core.apply_remote_rename(str(tmp_path), "/vol1/root",
                                           b"/other/a", b"/other/b")
    assert ok is False and "远程根" in msg
