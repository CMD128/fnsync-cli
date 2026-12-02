#!/usr/bin/env python3
"""limits.py —— 限速与日志保留（让 settings.json 里的配置真正生效）。

settings.json 里已有 max_upload_kbps / max_download_kbps / log_max_count_wan /
log_retain_days，之前只是存着不生效。这里给一个进程级的令牌桶 + 日志清理。

用法：
    from .limits import throttle, prune_logs
    throttle("download", len(chunk))    # 每收一块就配速一次
    prune_logs()                        # 清理过旧的日志（内部节流，1 分钟最多一次）
"""
from __future__ import annotations

import json
import os
import threading
import time

BASE = os.path.expanduser("~/.lnxsync")
SETTINGS = os.path.join(BASE, "settings.json")
LOGDIR = os.path.join(BASE, "logs")

_LOCK = threading.Lock()
_PACE = {"upload": (0.0, 0.0, 0.0), "download": (0.0, 0.0, 0.0)}  # kind -> (已发字节, 起点, kbps)
_LAST_PRUNE = 0.0
_settings_cache = {"ts": 0.0, "v": {}}


def settings() -> dict:
    """读 settings.json（1 秒缓存，避免每条文件都读盘）。"""
    now = time.time()
    if now - _settings_cache["ts"] < 1.0:
        return _settings_cache["v"]
    try:
        v = json.load(open(SETTINGS))
    except Exception:
        v = {}
    _settings_cache.update(ts=now, v=v if isinstance(v, dict) else {})
    return _settings_cache["v"]


def _kbps(kind: str) -> float:
    s = settings()
    key = "max_upload_kbps" if kind == "upload" else "max_download_kbps"
    try:
        return float(s.get(key) or 0)
    except Exception:
        return 0.0


def throttle(kind: str, nbytes: int) -> float:
    """按当前限速把这一次传输"节流"到合适的速度，返回实际等待秒数。

    实现是"起步计时 + 累计字节"的配速器，而不是"传完再睡"：
      - 在**每次**收发一小块之后调用（64 KiB 级），速度才是平滑的；
      - 内部自己纠正：前面慢下来过，后面会自动少等；
      - 限速值改了会自动重置时间轴。

    早先是在传输**之前**用整个文件大小调用一次，效果是"先卡住 N 秒，然后全速冲过去"，
    带宽看着是限住了，但完全是突发式的。逐块调用后才真的平滑。
    """
    kbps = _kbps(kind)
    if kbps <= 0 or nbytes <= 0:
        return 0.0
    rate = kbps * 1024.0
    now = time.monotonic()
    with _LOCK:
        sent, start, cached = _PACE[kind]
        if cached != kbps or start == 0.0:
            sent, start, cached = 0.0, now, kbps
            _PACE[kind] = (0.0, now, kbps)
        sent += nbytes
        _PACE[kind] = (sent, start, cached)
        expected = sent / rate              # 这么多字节"应该"用掉的秒数
        wait = expected - (now - start)
    if wait > 0.01:
        time.sleep(wait)
        return wait
    return 0.0


def prune_logs(force: bool = False) -> dict:
    """按 log_max_count_wan（每个任务日志最多保留的条数）与 log_retain_days 清理。"""
    global _LAST_PRUNE
    now = time.time()
    with _LOCK:
        if not force and now - _LAST_PRUNE < 60:
            return {"skipped": True}
        _LAST_PRUNE = now
    s = settings()
    try:
        max_lines = int(s.get("log_max_count_wan") or 0)
    except Exception:
        max_lines = 0
    try:
        keep_days = float(s.get("log_retain_days") or 0)
    except Exception:
        keep_days = 0.0
    removed = {"files": 0, "lines": 0}
    if not os.path.isdir(LOGDIR):
        return removed
    cutoff = now - keep_days * 86400 if keep_days > 0 else None
    for name in os.listdir(LOGDIR):
        if not name.endswith(".log"):
            continue
        p = os.path.join(LOGDIR, name)
        try:
            if cutoff and os.path.getmtime(p) < cutoff:
                os.remove(p)
                removed["files"] += 1
                continue
            if max_lines > 0:
                with open(p, encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                if len(lines) > max_lines:
                    drop = len(lines) - max_lines
                    with open(p, "w", encoding="utf-8") as f:
                        f.writelines(lines[drop:])
                    removed["lines"] += drop
        except OSError:
            continue
    return removed
