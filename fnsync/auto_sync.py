#!/usr/bin/env python3
"""auto_sync.py —— 把任务跑成事件驱动循环（GUI「自动同步」开关的后端）。

每个任务一个守护线程 + 一个 stop Event，调 `sync_engine.watch_events(..., stop=...)`。
线程退出时自动从 RUNNERS 里摘掉；进程退出（daemon）不影响任务数据。

对外：
    start(cfg, task)       启动（幂等：已启动则忽略）
    stop(tid)              停止
    stop_all()             GUI 关掉时清理
    is_running(tid)        是否在跑
    running_ids()          正在跑的任务 id 列表
    start_enabled(cfg)     进程启动时恢复 auto=true 且 enabled=true 的任务
"""
from __future__ import annotations

import os
import threading

from . import sync_core, sync_engine
from . import tasks as T
from .sync_core import SyncJob

RUNNERS: dict[str, dict] = {}
LOCK = threading.Lock()
POLL = float(os.environ.get("LNX_POLL", "5"))     # 本地扫描兜底周期（秒），0=关闭


def _poll_loop(job, tid, stop, log, period: float = None):
    """不用事件通道时（中继/公网场景）的兜底：定时整轮比对。

    `events=false` 时走这里——WS 只能连本机 5667，中继下通常打不通，
    与其一直重连失败，不如安静地轮询（比官方那套 2 秒全树温和，默认 10s）。
    """
    period = period or max(POLL, 10.0)
    log(f"[auto] 轮询模式（events=false），每 {period:g}s 比一轮")
    while not stop.is_set():
        try:
            acts = sync_core.sync_plan(job.cfg, job.local, job.remote, job.mode, job.rules)
            if job.mode == "two-way":
                acts += sync_core.plan_deletes(job.cfg, job.local, job.remote)
            if acts:
                done = sync_core.sync_apply(job.cfg, job.local, job.remote, acts, key=tid)
                log(f"[auto] {len(done)} 个动作")
            sync_core._save_state(job.local,
                                  sync_core._snapshot_local(job.local, job.rules))
        except sync_core.DeleteGuardError as e:
            log(f"[auto] 被删除闸拦下：{e}")
        except Exception as e:
            log(f"[auto] 轮询异常 {type(e).__name__}: {e}")
        stop.wait(period)


def _spawn(cfg, task):
    tid = task["id"]
    stop = threading.Event()
    log = lambda m: T.log(tid, m)

    def run():
        try:
            job = SyncJob(cfg, task["local"], task["remote"],
                          task.get("mode", "two-way"), task.get("rules") or {}).normalized()
            if job.cfg.get("events", True) is False:
                _poll_loop(job, tid, stop, log)
            else:
                sync_engine.watch_events(
                    job.cfg, job.local, job.remote, job.mode, job.rules,
                    local_poll=POLL, stop=stop, log=log, key=tid,
                )
        except Exception as e:                      # 兜底：线程不能静默死
            log(f"[auto] 自动同步异常 {type(e).__name__}: {e}")
        finally:
            log("[auto] 自动同步线程结束")
            with LOCK:
                RUNNERS.pop(tid, None)

    th = threading.Thread(target=run, name=f"auto-{tid}", daemon=True)
    RUNNERS[tid] = {"thread": th, "stop": stop, "task": task}
    th.start()
    T.log(tid, f"[auto] 自动同步已启动（本地扫描兜底 {POLL:g}s）")
    return th


def start(cfg, task) -> bool:
    """返回 True 表示本次真的启动了（False = 已在跑 / 按需任务 / 已暂停）。"""
    tid = task["id"]
    if task.get("on_demand"):
        T.log(tid, "[auto] 该任务是按需同步，不启动后台自动同步")
        return False
    with LOCK:
        cur = RUNNERS.get(tid)
        if cur and cur["thread"].is_alive():
            return False
    _spawn(cfg, task)
    return True


def stop(tid) -> bool:
    with LOCK:
        cur = RUNNERS.pop(tid, None)
    if not cur:
        return False
    cur["stop"].set()
    try:
        cur["thread"].join(timeout=3)
    except Exception:
        pass
    T.log(tid, "[auto] 自动同步已停止")
    return True


def stop_all():
    for tid in list(RUNNERS):
        stop(tid)


def is_running(tid) -> bool:
    cur = RUNNERS.get(tid)
    return bool(cur and cur["thread"].is_alive())


def running_ids() -> list:
    return [tid for tid, r in RUNNERS.items() if r["thread"].is_alive()]


def start_enabled(cfg) -> int:
    """进程启动时恢复：任务里 auto=true 且 enabled=true 的，重新拉起。"""
    n = 0
    for t in T.load():
        if t.get("auto") and t.get("enabled", True):
            if start(cfg, t):
                n += 1
    return n
