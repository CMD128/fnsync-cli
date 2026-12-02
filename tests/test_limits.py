"""限速配速器：按量耗时、可改速率、不限速时立刻返回。"""
from __future__ import annotations

import time

import pytest

from fnsync import limits


@pytest.fixture(autouse=True)
def reset():
    limits._PACE = {k: (0.0, 0.0, 0.0) for k in limits._PACE}
    limits._settings_cache.update(ts=0.0, v={})
    yield
    limits._PACE = {k: (0.0, 0.0, 0.0) for k in limits._PACE}
    limits._settings_cache.update(ts=0.0, v={})


def test_unlimited_is_instant(monkeypatch):
    monkeypatch.setattr(limits, "_kbps", lambda kind: 0.0)
    t0 = time.monotonic()
    for _ in range(100):
        assert limits.throttle("upload", 65536) == 0.0
    assert time.monotonic() - t0 < 0.1


def test_pacing_matches_rate(monkeypatch):
    """1 MB/s 下传 1 MB 应该花掉约 1 秒。"""
    monkeypatch.setattr(limits, "_kbps", lambda kind: 1024.0)   # 1024 KB/s = 1 MB/s
    chunk = 64 * 1024
    t0 = time.monotonic()
    for _ in range(16):                                         # 16 * 64 KiB = 1 MiB
        limits.throttle("upload", chunk)
    elapsed = time.monotonic() - t0
    assert 0.85 < elapsed < 1.35, elapsed


def test_rate_change_resets(monkeypatch):
    rate = {"v": 0.0}
    monkeypatch.setattr(limits, "_kbps", lambda kind: rate["v"])
    limits.throttle("upload", 1024)                 # 不限速，不计时
    rate["v"] = 1024.0
    t0 = time.monotonic()
    for _ in range(8):                              # 512 KiB @ 1 MB/s ≈ 0.5s
        limits.throttle("upload", 64 * 1024)
    elapsed = time.monotonic() - t0
    assert 0.35 < elapsed < 0.9, elapsed


def test_zero_bytes_is_noop(monkeypatch):
    monkeypatch.setattr(limits, "_kbps", lambda kind: 1024.0)
    assert limits.throttle("upload", 0) == 0.0


def test_prune_logs_keeps_recent(home):
    from fnsync import tasks
    for i in range(8):
        tasks.log("t1", f"第 {i} 行")
    tasks.save_settings({"log_max_count_wan": 0, "log_retain_days": 360})
    r = limits.prune_logs(force=True)
    assert r.get("skipped") is not True
    assert len(tasks.read_log("t1", 100)) <= 8
