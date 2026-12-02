#!/usr/bin/env python3
"""progress.py —— 进程内同步进度表（GUI 的进度条读它）。

`sync_apply` 每处理一个动作就更新这里，`webui` 的 `/api/progress` 轮询返回快照。
不落盘：进程重启后进度归零，这是对的（进度只对"正在跑的这一次"有意义）。

键用任务 id；`auto_sync` 的后台线程、GUI 的「立即同步」都用同一个键，
所以卡片上的进度条对两种触发方式都成立。
"""
from __future__ import annotations

import threading
import time

STATE: dict[str, dict] = {}
LOCK = threading.RLock()
KEEP = 32          # 只留最近若干条，避免长跑进程里无限增长


def _now() -> float:
    return time.time()


def _trim():
    if len(STATE) <= KEEP:
        return
    for k, _ in sorted(STATE.items(), key=lambda kv: kv[1].get("updated", 0))[:len(STATE) - KEEP]:
        STATE.pop(k, None)


def begin(key, total_files=0, total_bytes=0, phase="scan", msg=""):
    """一轮同步开始。"""
    if not key:
        return
    with LOCK:
        STATE[key] = {"key": key, "active": True, "phase": phase, "msg": msg,
                      "rel": "", "size": 0, "sent": 0, "offset": 0, "resumed": False,
                      "files": int(total_files), "index": 0, "bytes_total": int(total_bytes),
                      "bytes_done": 0, "started": _now(), "updated": _now()}
        _trim()


def phase(key, phase, msg=""):
    if not key:
        return
    with LOCK:
        st = STATE.get(key)
        if st is None:
            return
        st.update(phase=phase, msg=msg, updated=_now())


def file_start(key, rel, size=0, offset=0):
    """开始处理一个文件。offset>0 表示这条是续传（本地/远端已有前缀）。"""
    if not key:
        return
    with LOCK:
        st = STATE.get(key)
        if st is None:
            return
        st.update(rel=rel, size=int(size), sent=0, offset=int(offset),
                  resumed=bool(offset), updated=_now())
        st["index"] = int(st.get("index", 0)) + 1


def bytes_done(key, sent, total=None, offset=0):
    """上传进度回调：sent / total 都是这个文件的字节数。"""
    if not key:
        return
    with LOCK:
        st = STATE.get(key)
        if st is None:
            return
        st["sent"] = int(sent)
        if total:
            st["size"] = int(total)
        if offset:
            st["offset"] = int(offset)
            st["resumed"] = True
        st["updated"] = _now()


def file_done(key, rel=None, size=None, failed=False):
    if not key:
        return
    with LOCK:
        st = STATE.get(key)
        if st is None:
            return
        add = int(size if size is not None else st.get("size") or 0)
        st["bytes_done"] = int(st.get("bytes_done", 0)) + add
        st["sent"] = 0
        st["size"] = 0
        st["offset"] = 0
        st["resumed"] = False
        if rel:
            st["rel"] = rel
        st["updated"] = _now()


def finish(key, ok=True, msg=""):
    if not key:
        return
    with LOCK:
        st = STATE.get(key)
        if st is None:
            return
        st.update(active=False, phase="done" if ok else "failed", msg=msg,
                  sent=0, size=0, offset=0, resumed=False, updated=_now())


def snapshot(key):
    """单任务快照，附带百分比，GUI 直接用。"""
    with LOCK:
        st = STATE.get(key)
        if not st:
            return None
        out = dict(st)
    out["percent"] = _pct(out)
    return out


def all_snapshot():
    with LOCK:
        keys = list(STATE)
    return {k: snapshot(k) for k in keys}


def _pct(st) -> float:
    """单文件优先（更细）；没有单文件进度就退回整轮字节进度。"""
    if st.get("size"):
        return round(min(100.0, 100.0 * st.get("sent", 0) / st["size"]), 1)
    tot = st.get("bytes_total") or 0
    if tot:
        return round(min(100.0, 100.0 * st.get("bytes_done", 0) / tot), 1)
    return 0.0
