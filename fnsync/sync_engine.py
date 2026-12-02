#!/usr/bin/env python3
"""lnx-sync 同步引擎（CLI + 事件循环层）

真正的逻辑在 sync_core.py；这里只保留 watch / watch-events / main。
以下是历史用法：
  python3 sync_engine.py scan  --root /path/to/local
  python3 sync_engine.py sync  --config cfg.json --root ~/SyncLab --remote /vol1/.../SyncLab
  python3 sync_engine.py watch-events --config cfg.json --root ~/SyncLab --remote /vol1/.../SyncLab
"""
from __future__ import annotations
import argparse, json, os, sys, time

from .sync_core import (  # noqa: F401  re-export：旧调用方仍然 from sync_engine import *
    STATE_NAME, SYS_EXT, DeleteGuardError, scan_local, push, should_skip, sync_plan,
    plan_deletes, sync_apply, pull_one, pull_tree, remote_list, verify,
    apply_remote_rename, _snapshot_local,
    _load_state, _save_state, load_pending, save_pending, PENDING_NAME, _retry,
)

def watch(cfg, local_root, remote_root, interval=5, mode="two-way", rules=None, once=False):
    """轮询式自动同步（WS 事件通道未解前的替代方案）。"""
    import time as _t, json as _j
    print(f"[watch] interval={interval}s mode={mode} {local_root} <-> {remote_root}", flush=True)
    while True:
        try:
            acts = sync_plan(cfg, local_root, remote_root, mode, rules)
            if mode == "two-way":
                acts += plan_deletes(cfg, local_root, remote_root)
            if acts:
                done = sync_apply(cfg, local_root, remote_root, acts)
                print(f"[watch] {_t.strftime('%H:%M:%S')} 执行 {len(done)} 个动作", flush=True)
            else:
                print(f"[watch] {_t.strftime('%H:%M:%S')} 无变化", flush=True)
        except Exception as e:
            print(f"[watch] {_t.strftime('%H:%M:%S')} 异常 {type(e).__name__}: {e}", flush=True)
        if once:
            return
        _t.sleep(interval)

class _Stopped(Exception):
    """内部信号：收到 stop 请求，退出事件循环。"""

def watch_events(cfg, local_root, remote_root, mode="two-way", rules=None,
                 local_poll=5.0, debounce=0.6, max_backoff=30.0, stop=None,
                 log=print, on_rename=None, key=None):
    """事件驱动自动同步（WS /sync/event/register），带重连与状态落盘。

    - NAS 侧变动：服务端推 NasEvent，立刻跑一轮同步；
    - 本地改动：没有本地 inotify 时用 local_poll 秒的周期扫描兜底（0 = 关闭）；
    - 事件按 debounce 合并；
    - 断线按 1→2→4…→max_backoff 退避重连并重新 AddWatch；
    - 每轮结束都刷新 .lnxsync-state.json，否则 plan_deletes 的 prev 会永久过期；
    - `stop`：threading.Event，set 后尽快退出（GUI 的自动同步开关用它）；
    - `log`：日志出口，GUI 里接到任务日志；
    - `on_rename(src, dst)`：收到 Rename 事件时先尝试本地改名，省掉一次删+重下载；
    - `key`：进度表的键（任务 id），GUI 的进度条靠它。
    """
    import time as _t, os as _os, uuid
    from . import core as lnxsync
    from . import ws_events

    local_root = _os.path.abspath(_os.path.expanduser(local_root))

    def halted():
        return stop is not None and stop.is_set()

    def nap(sec):
        """可中断的 sleep：stop.set() 后最多 0.1s 返回。"""
        end = _t.time() + sec
        while _t.time() < end:
            if halted():
                raise _Stopped
            _t.sleep(min(0.1, max(0.0, end - _t.time())))
        if halted():
            raise _Stopped

    def run_once(reason):
        try:
            acts = sync_plan(cfg, local_root, remote_root, mode, rules)
            if mode == "two-way":
                acts += plan_deletes(cfg, local_root, remote_root)
            done = sync_apply(cfg, local_root, remote_root, acts, key=key) if acts else []
            if acts:
                log(f"[events] {_t.strftime('%H:%M:%S')} {reason} → 执行 {len(done)} 个动作")
            else:
                log(f"[events] {_t.strftime('%H:%M:%S')} {reason} → 无变化")
        except DeleteGuardError as e:
            log(f"[events] {_t.strftime('%H:%M:%S')} {reason} 被删除闸拦下：{e}")
        except Exception as e:
            log(f"[events] {_t.strftime('%H:%M:%S')} {reason} 异常 {type(e).__name__}: {e}")
        finally:
            try:
                _save_state(local_root, _snapshot_local(local_root, rules))
            except Exception:
                pass

    def _do_rename(src, dst):
        if on_rename:
            return on_rename(src, dst)
        ok, msg = apply_remote_rename(local_root, remote_root, src, dst)
        log(f"[events] {_t.strftime('%H:%M:%S')} NAS 改名 → 本地{'已跟随' if ok else '跳过'}：{msg}")

    def open_watch():
        tok = lnxsync.login(cfg["host"], cfg["user"], cfg["password"])
        cli = ws_events.EventClient(cfg["host"], remote_root, tok.get("uid", 1000),
                                    cfg.get("connid"), token=str(tok.get("token", "")))
        cli.connect(str(uuid.uuid4()))
        return cli, cli.add_watch({})

    backoff = 1.0
    cli = None
    last_local = _snapshot_local(local_root, rules)   # 首轮不触发
    waited = 0.0
    try:
        while True:
            if halted():
                raise _Stopped
            if cli is None:
                try:
                    cli, rid = open_watch()
                    backoff = 1.0
                    log(f"[events] 已连接 AddWatch req_id={rid} {local_root} <-> {remote_root} "
                        f"mode={mode} poll={local_poll}s")
                except Exception as e:
                    log(f"[events] 连接失败 {type(e).__name__}: {e}，{backoff:.0f}s 后重试")
                    nap(backoff)
                    backoff = min(backoff * 2, max_backoff)
                    continue

            fired = False
            step = min(0.5, local_poll or 0.5)
            try:
                for op, pt in cli.recv_loop(step):
                    ev = cli.parse_event(pt)
                    k = ev.get("kind")
                    if k == "NasEvent":
                        kinds = [e.get("kind") for e in ev.get("events", [])]
                        paths = [e.get("path") for e in ev.get("events", []) if e.get("path")]
                        log(f"[events] {_t.strftime('%H:%M:%S')} NAS 事件 {kinds} {paths[:5]}")
                        for e in ev.get("events", []):
                            if e.get("kind") == "rename" and e.get("path") and e.get("dst_path"):
                                try:
                                    _do_rename(e["path"], e["dst_path"])
                                except Exception as ex:
                                    log(f"[events] 改名处理异常 {type(ex).__name__}: {ex}")
                        fired = True
                    elif k == "CtlAction" and ev.get("error"):
                        log(f"[events] watch 错误 {ev['error']}")
            except ws_events.ConnectionClosed as e:
                log(f"[events] {_t.strftime('%H:%M:%S')} 连接断开：{e}，重连")
                try:
                    cli.sock.close()
                except Exception:
                    pass
                cli = None
                nap(backoff)
                backoff = min(backoff * 2, max_backoff)
                continue
            except Exception as e:
                log(f"[events] {_t.strftime('%H:%M:%S')} 读取异常 {type(e).__name__}: {e}，重连")
                try:
                    cli.sock.close()
                except Exception:
                    pass
                cli = None
                nap(backoff)
                backoff = min(backoff * 2, max_backoff)
                continue

            if fired:
                nap(debounce)
                merged = 0
                try:
                    for op, pt in cli.recv_loop(0.2):
                        merged += 1
                except Exception:
                    pass
                if merged:
                    log(f"[events] {_t.strftime('%H:%M:%S')} 合并 {merged} 帧")
                run_once("NAS 事件")
                waited = 0.0
                continue

            if local_poll:
                waited += step
                if waited >= local_poll:
                    waited = 0.0
                    cur = _snapshot_local(local_root, rules)
                    if cur != last_local:
                        last_local = cur
                        nap(debounce)
                        run_once("本地变化")
    except _Stopped:
        log("[events] 收到停止请求，退出事件循环")
    finally:
        if cli is not None:
            try:
                cli.sock.close()
            except Exception:
                pass

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["scan", "pull", "get", "del", "push", "verify", "sync", "watch", "watch-events"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("arg2", nargs="?")
    ap.add_argument("--root", default=".")
    ap.add_argument("--remote", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--interval", type=int, default=5)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--mode", default="two-way", choices=["two-way","upload-only","download-only"])
    ap.add_argument("--no-dot-prefix-filter", action="store_true")
    ap.add_argument("--exclude-ext", default="ink,pst,swp")
    ap.add_argument("--min-size", type=int, default=None)
    ap.add_argument("--max-size", type=int, default=None)
    ap.add_argument("--config")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()

    if a.cmd == "push":
        cfg0 = {}
        if a.config and os.path.exists(a.config):
            cfg0 = json.load(open(a.config))
        if not cfg0.get("host"):
            print("需要 --config", file=sys.stderr); return 2
        r = push(cfg0, a.root, a.remote or cfg0.get("root"))
        print(json.dumps({"total": r["total"], "ok": r["ok"], "fail": r["fail"],
                          "sample": r["details"][:5]}, ensure_ascii=False, indent=2))
        return 0 if r["fail"] == 0 else 1

    if a.cmd in ("watch", "watch-events"):
        cfg0 = json.load(open(a.config)) if a.config and os.path.exists(a.config) else {}
        if not cfg0.get("host"):
            print("需要 --config", file=sys.stderr); return 2
        rules = {"exclude_dot_prefix": not a.no_dot_prefix_filter,
                 "exclude_extensions": [x for x in a.exclude_ext.split(",") if x],
                 "min_size": a.min_size, "max_size": a.max_size}
        if a.cmd == "watch":
            watch(cfg0, a.root, a.remote or cfg0.get("root"), a.interval, a.mode, rules, a.once)
        else:
            watch_events(cfg0, a.root, a.remote or cfg0.get("root"), a.mode, rules,
                         local_poll=a.interval)
        return 0

    if a.cmd == "sync":
        cfg0 = json.load(open(a.config)) if a.config and os.path.exists(a.config) else {}
        if not cfg0.get("host"):
            print("需要 --config", file=sys.stderr); return 2
        remote = a.remote or cfg0.get("root")
        rules = {"exclude_dot_prefix": not a.no_dot_prefix_filter,
                 "exclude_extensions": [x for x in a.exclude_ext.split(",") if x],
                 "min_size": a.min_size, "max_size": a.max_size}
        acts = sync_plan(cfg0, a.root, remote, a.mode, rules) + (plan_deletes(cfg0, a.root, remote) if a.mode == "two-way" else [])
        if a.dry_run:
            print(json.dumps({"actions": len(acts), "plan": acts[:20]}, ensure_ascii=False, indent=2))
            return 0
        done = sync_apply(cfg0, a.root, remote, acts)
        import os as _os2
        now = {}
        _root = _os2.path.abspath(_os2.path.expanduser(a.root))
        for base, dirs, fs in _os2.walk(_root):
            for f in fs:
                fp = _os2.path.join(base, f)
                rel = _os2.path.relpath(fp, _root).replace(_os2.sep, "/")
                if rel != STATE_NAME:
                    now[rel] = [_os2.path.getsize(fp), int(_os2.path.getmtime(fp))]
        for dd in done:
            if dd.get("op") == "delete" and dd.get("status") != 200:
                now[dd["rel"]] = [0, 0]
        _save_state(_os2.path.abspath(_os2.path.expanduser(a.root)), now)
        print(json.dumps({"actions": len(acts), "done": done[:20]}, ensure_ascii=False, indent=2))
        return 0

    if a.cmd == "verify":
        cfg0 = json.load(open(a.config)) if a.config and os.path.exists(a.config) else {}
        if not cfg0.get("host"):
            print("需要 --config", file=sys.stderr); return 2
        r = verify(cfg0, a.root, a.remote or cfg0.get("root"))
        print(json.dumps({"same": len(r["same"]), "diff": r["diff"], "missing": r["missing"]},
                         ensure_ascii=False, indent=2))
        return 0 if not r["diff"] and not r["missing"] else 1

    if a.cmd == "scan":
        m = scan_local(a.root)
        print(json.dumps({"files": len([1 for v in m.values() if not v[2]]),
                          "dirs": len([1 for v in m.values() if v[2]]),
                          "sample": list(m.items())[:5]}, ensure_ascii=False, indent=2))
        return 0

    cfg = {}
    if a.config and os.path.exists(a.config):
        cfg = json.load(open(a.config))
    if not cfg.get("host"):
        print("需要 --config", file=sys.stderr); return 2

    from . import core as lnxsync
    d, ws = lnxsync.connect(cfg)
    try:
        if a.cmd == "pull":
            st, hd, body = d.travel()
            out = a.out or "manifest.bin"
            open(out, "wb").write(body)
            print(json.dumps({"status": st, "len": len(body), "out": out}))
        elif a.cmd == "get":
            st, hd, body = d.gendiff(a.arg)
            open(a.arg2 or os.path.basename(a.arg), "wb").write(body)
            print(json.dumps({"status": st, "len": len(body)}))
        elif a.cmd == "del":
            st, hd, body = d.call("delete", "POST", b"", path=a.arg)
            print(json.dumps({"status": st, "resp": body[:60].decode("utf-8", "replace")}))
    finally:
        try: ws.close()
        except Exception: pass
    return 0

if __name__ == "__main__":
    sys.exit(main())
