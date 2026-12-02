#!/usr/bin/env python3
"""任务持久化：~/.lnxsync/tasks.json + 每任务日志 ~/.lnxsync/logs/<id>.log"""
from __future__ import annotations
import json, os, time, uuid

BASE = os.path.expanduser("~/.lnxsync")
TASKS = os.path.join(BASE, "tasks.json")
LOGDIR = os.path.join(BASE, "logs")


def _ensure():
    os.makedirs(LOGDIR, exist_ok=True)


def load() -> list:
    _ensure()
    try:
        return json.load(open(TASKS)).get("tasks", [])
    except Exception:
        return []


def save(tasks: list):
    _ensure()
    tmp = TASKS + ".tmp"
    json.dump({"tasks": tasks, "ts": int(time.time())}, open(tmp, "w"), ensure_ascii=False, indent=2)
    os.replace(tmp, TASKS)


NAME_MAX = 32


class TaskError(Exception):
    pass


def _check_name(name, tasks, skip_id=None):
    n = (name or "").strip()
    if not n:
        raise TaskError("任务名称不能为空")
    if len(n) > NAME_MAX:
        raise TaskError(f"任务名称超过上限（最多 {NAME_MAX} 字）")
    for t in tasks:
        if t["name"] == n and t["id"] != skip_id:
            raise TaskError("任务已存在")
    return n


def add(name, local, remote, mode="two-way", rules=None, on_demand=False) -> dict:
    tasks = load()
    name = _check_name(name, tasks)
    t = {"id": uuid.uuid4().hex[:8], "name": name, "local": local, "remote": remote,
         "mode": mode, "rules": rules or {}, "on_demand": bool(on_demand),
         "enabled": True, "auto": False, "last_sync": None, "last_result": None,
         "created": int(time.time())}
    tasks.append(t); save(tasks)
    return t


def update(tid, **kw) -> dict | None:
    tasks = load()
    for t in tasks:
        if t["id"] == tid:
            if "name" in kw:
                kw["name"] = _check_name(kw["name"], tasks, skip_id=tid)
            t.update({k: v for k, v in kw.items() if k in
                      ("name", "local", "remote", "mode", "rules", "on_demand",
                       "enabled", "auto", "last_sync", "last_result")})
            save(tasks); return t
    return None


def remove(tid) -> bool:
    tasks = load()
    n = [t for t in tasks if t["id"] != tid]
    if len(n) == len(tasks):
        return False
    save(n)
    return True


def log(tid, msg):
    _ensure()
    try:                                  # 每 60s 最多清理一次，按 settings 保留策略
        from . import limits
        limits.prune_logs()
    except Exception:
        pass
    p = os.path.join(LOGDIR, f"{tid}.log")
    with open(p, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {msg}\n")


def read_log(tid, lines=200) -> list:
    p = os.path.join(LOGDIR, f"{tid}.log")
    try:
        return open(p).read().splitlines()[-lines:]
    except Exception:
        return []


SETTINGS = os.path.join(BASE, "settings.json")
DEFAULT_SETTINGS = {
    "autostart": True,
    "auto_update": True,
    "log_max_count_wan": 100,
    "log_retain_days": 360,
    "max_upload_kbps": 0,
    "max_download_kbps": 0,
    "concurrency": 4,
    "connection": {},
}


def load_settings() -> dict:
    _ensure()
    try:
        d = json.load(open(SETTINGS))
        return {**DEFAULT_SETTINGS, **d}
    except Exception:
        return dict(DEFAULT_SETTINGS)


def save_settings(patch: dict) -> dict:
    _ensure()
    cur = load_settings(); cur.update({k: v for k, v in patch.items() if k in DEFAULT_SETTINGS})
    tmp = SETTINGS + ".tmp"
    json.dump(cur, open(tmp, "w"), ensure_ascii=False, indent=2)
    os.replace(tmp, SETTINGS)
    return cur
