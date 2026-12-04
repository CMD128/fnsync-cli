#!/usr/bin/env python3
"""lnx-sync 的本地 Web 界面：把 Win 客户端同款布局跑在 Linux 上。

serve(cfg, port) 启动 http://127.0.0.1:<port>/ ，页面调用 /api/* ，
由 lnxsync 核心（自算 x-sign）完成真正的同步动作。
"""
from __future__ import annotations
import json, os, threading, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(HERE, "web")
STATE = {"cfg": None, "data": None, "ws": None, "last": None, "log": []}
VERSION = "0.26.0-linux"      # 自研 Linux 客户端版本（设置页展示）


def _ensure():
    from . import core as lnxsync
    if STATE["data"] is None:
        d, ws = lnxsync.connect(STATE["cfg"])
        STATE["data"], STATE["ws"] = d, ws
        STATE["log"].append({"t": __import__("time").time(), "msg": "已连接（自算 x-sign）"})
    return STATE["data"]


def _log(msg):
    import time
    STATE["log"].append({"t": time.time(), "msg": msg})
    STATE["log"] = STATE["log"][-200:]


def api(path, body):
    from . import core as lnxsync
    if path == "/api/settings":
        from . import tasks as T
        return {"settings": T.load_settings()}
    if path == "/api/settings/save":
        from . import tasks as T, autostart
        st = T.save_settings(body or {})
        ast = autostart.apply(st)          # 真写/删 ~/.config/autostart/lnxsync.desktop
        return {"ok": True, "settings": st, "autostart": ast}
    if path == "/api/tasks":
        from . import tasks as T, auto_sync
        ts = T.load()
        run = set(auto_sync.running_ids())
        for t in ts:
            t["auto_running"] = t["id"] in run
        return {"tasks": ts}
    if path == "/api/tasks/add":
        from . import tasks as T
        try:
            b = body or {}
            t = T.add(b.get("name") or "同步任务", b.get("local") or "",
                      b.get("remote") or STATE["cfg"].get("root"),
                      mode=b.get("mode") or "two-way", rules=b.get("rules"),
                      on_demand=b.get("on_demand", False))
        except T.TaskError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "task": t}
    if path == "/api/tasks/update":
        from . import tasks as T
        try:
            t = T.update((body or {}).get("id"), **{k: v for k, v in (body or {}).items() if k != "id"})
        except T.TaskError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": bool(t), "task": t}
    if path == "/api/tasks/toggle":
        from . import tasks as T
        tid = (body or {}).get("id")
        cur = next((x for x in T.load() if x["id"] == tid), None)
        if not cur:
            return {"ok": False, "error": "任务不存在"}
        t = T.update(tid, enabled=not cur.get("enabled", True))
        if not t["enabled"]:
            from . import auto_sync
            auto_sync.stop(tid)
        elif t.get("auto"):
            from . import auto_sync
            auto_sync.start(STATE["cfg"], t)
        T.log(tid, "任务已暂停" if not t["enabled"] else "任务已恢复")
        return {"ok": True, "enabled": t["enabled"]}
    if path == "/api/tasks/pull":
        from . import tasks as T, sync_engine
        tid = (body or {}).get("id")
        rel = (body or {}).get("rel") or ""
        tk = next((x for x in T.load() if x["id"] == tid), None)
        if not tk:
            return {"ok": False, "error": "任务不存在"}
        count = 0
        if rel == "" or rel.endswith("/"):          # 空串或带斜杠 = 拉整棵
            r = sync_engine.pull_tree(STATE["cfg"], tk["local"], tk["remote"], rel, key=tid)
            count = r.get("ok", 0)
        else:
            r = sync_engine.pull_one(STATE["cfg"], tk["local"], tk["remote"], rel, key=tid)
        T.log(tid, f"按需拉取 {rel}: {'成功' if r.get('ok') else r.get('error')}"
                   + (f"（{count} 个文件）" if count else ""))
        return r
    if path == "/api/tasks/remote":
        from . import tasks as T, sync_core
        tid = (body or {}).get("id")
        tk = next((x for x in T.load() if x["id"] == tid), None)
        if not tk:
            return {"ok": False, "error": "任务不存在"}
        try:
            files = sync_core.remote_list(STATE["cfg"], tk["remote"], tk.get("rules"))
        except Exception as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "files": files[:500], "total": len(files)}
    if path == "/api/discover":
        from . import discovery
        try:
            devs = discovery.discover(2.5)
        except Exception as e:
            return {"ok": False, "error": str(e), "devices": []}
        return {"ok": True, "devices": devs}
    if path == "/api/connection":
        from . import tasks as T
        cfg = STATE["cfg"] or {}
        saved = (T.load_settings() or {}).get("connection") or {}
        if body is not None:                      # POST：保存（重启后生效）
            conn = {k: (body.get(k) if body.get(k) is not None else saved.get(k))
                    for k in ("mode", "host", "fnid", "login_port", "http_port",
                              "data_port", "nas_name", "events")}
            T.save_settings({"connection": conn})
            return {"ok": True, "saved": conn, "need_restart": True}
        return {"ok": True, "effective": {
            "host": cfg.get("host", ""), "user": cfg.get("user", ""),
            "root": cfg.get("root", ""), "nas_name": cfg.get("nas_name", ""),
            "login_port": int(cfg.get("login_port") or 5666),
            "http_port": int(cfg.get("http_port") or 443),
            "data_port": int(cfg.get("data_port") or 5667),
            "fnid": cfg.get("fnid", ""), "events": cfg.get("events", True),
        }, "saved": saved}
    if path == "/api/version":
        return {"version": VERSION}
    if path == "/api/update/check":
        return {"ok": True, "current": VERSION, "latest": VERSION, "has_update": False,
                "note": "自研 Linux 构建，没有远端更新源"}
    if path == "/api/fs/remote":
        from . import sync_core
        cfg = STATE["cfg"]
        root = (body or {}).get("root") or cfg.get("root") or ""
        sub = ((body or {}).get("path") or "").strip("/")
        try:
            files = sync_core.remote_list(cfg, root)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        dirs, seen = [], set()
        for f in files:
            rel = f["rel"]
            if sub:
                if not rel.startswith(sub + "/"):
                    continue
                rest = rel[len(sub) + 1:]
            else:
                rest = rel
            if "/" in rest:
                d = rest.split("/")[0]
                if d not in seen:
                    seen.add(d)
                    dirs.append({"name": d, "path": (sub + "/" + d) if sub else d})
        dirs.sort(key=lambda x: x["name"])
        return {"ok": True, "path": sub, "dirs": dirs, "files": len(files)}
    if path == "/api/fs/remote_tree":
        from . import sync_core
        cfg = STATE["cfg"]
        root = (body or {}).get("root") or cfg.get("root") or ""
        try:
            dirs = sync_core.remote_dirs(cfg, root)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "root": root, "dirs": dirs}
    if path == "/api/fs/list":
        from . import fsbrowse
        return fsbrowse.listing((body or {}).get("path") or "~")
    if path == "/api/progress":
        from . import progress
        return {"progress": progress.all_snapshot()}
    if path == "/api/tasks/auto":
        from . import tasks as T, auto_sync
        tid = (body or {}).get("id")
        on = bool((body or {}).get("on"))
        cur = next((x for x in T.load() if x["id"] == tid), None)
        if not cur:
            return {"ok": False, "error": "任务不存在"}
        if on and not cur.get("enabled", True):
            return {"ok": False, "error": "任务已暂停，先恢复再开自动同步"}
        if on and cur.get("on_demand"):
            return {"ok": False, "error": "按需同步任务不启用后台自动同步"}
        t = T.update(tid, auto=on)
        if on:
            started = auto_sync.start(STATE["cfg"], t or cur)
            return {"ok": True, "auto": True, "started": started}
        auto_sync.stop(tid)
        return {"ok": True, "auto": False}
    if path == "/api/tasks/remove":
        from . import tasks as T, auto_sync
        tid = (body or {}).get("id")
        auto_sync.stop(tid)
        return {"ok": T.remove(tid)}
    if path == "/api/tasks/run":
        from . import tasks as T, sync_engine
        tid = (body or {}).get("id")
        tk = next((x for x in T.load() if x["id"] == tid), None)
        if not tk:
            return {"ok": False, "error": "任务不存在"}
        if not tk.get("enabled", True):
            T.log(tid, "任务已暂停，跳过本次同步")
            return {"ok": False, "error": "任务已暂停"}
        dry = bool((body or {}).get("dry"))
        try:
            mode = tk.get("mode", "two-way")
            acts = sync_engine.sync_plan(STATE["cfg"], tk["local"], tk["remote"], mode, tk.get("rules"))
            if mode == "two-way":
                acts += sync_engine.plan_deletes(STATE["cfg"], tk["local"], tk["remote"])
            if dry:                       # 预演：不产生任何 upload/delete
                done = sync_engine.sync_apply(STATE["cfg"], tk["local"], tk["remote"], acts,
                                              dry=True, key=tid)
                T.log(tid, f"预演：{len(done)} 个动作（未执行）")
                return {"ok": True, "dry": True, "actions": len(done), "plan": done[:20]}
            done = sync_engine.sync_apply(STATE["cfg"], tk["local"], tk["remote"], acts, key=tid)
            T.update(tid, last_sync=int(__import__("time").time()), last_result=f"{len(done)} 个动作")
            T.log(tid, f"同步完成：{len(done)} 个动作")
            return {"ok": True, "actions": len(done)}
        except Exception as e:
            T.log(tid, f"同步失败：{e}")
            T.update(tid, last_sync=int(__import__("time").time()), last_result=f"失败：{e}")
            return {"ok": False, "error": str(e)}
    if path == "/api/logs":
        from . import tasks as T
        b = body or {}
        lines = T.read_log(b.get("id"), 100000)
        q = (b.get("q") or "").strip()
        if q:
            lines = [ln for ln in lines if q in ln]
        total = len(lines)
        limit = max(1, min(int(b.get("limit") or 200), 2000))
        offset = max(0, int(b.get("offset") or 0))      # 从末尾往回跳过多少行
        end = max(0, total - offset)
        start = max(0, end - limit)
        return {"lines": lines[start:end], "total": total, "offset": offset,
                "has_more": start > 0}
    if path == "/api/tray":
        from . import tray
        return {"ok": True, "available": tray.available()}
    if path == "/api/status":
        cfg = STATE["cfg"]
        return {"connected": STATE["data"] is not None, "version": VERSION,
                "host": f"{cfg['host']}:5667",
                "nas": cfg.get("nas_name", "NAS"), "root": cfg.get("root", ""),
                "user": cfg.get("user", ""), "log": STATE["log"][-50:]}
    if path == "/api/connect":
        from .core import TwofaRequired
        try:
            d = _ensure(); _log("连接成功")
            return {"ok": True}
        except TwofaRequired as e:
            _log(f"需要两步验证：secret={e.secret}")
            return {"ok": False, "twofa": True, "secret": e.secret,
                    "otpauth": e.otpauth, "bound": e.payload.get("isBindTwofaSecret"),
                    "error": str(e)}
        except Exception as e:
            _log(f"连接失败：{e}")
            return {"ok": False, "error": str(e)}
    if path == "/api/disconnect":
        try: STATE["ws"] and STATE["ws"].close()
        except Exception: pass
        STATE["data"] = None; STATE["ws"] = None; _log("已断开")
        return {"ok": True}
    if path == "/api/travel":
        d = _ensure(); st, hd, payload = d.travel()
        STATE["last"] = payload
        open(os.path.join("/tmp", "lnxsync_manifest.bin"), "wb").write(payload)
        _log(f"travel status={st} len={len(payload)}")
        return {"status": st, "len": len(payload)}
    if path == "/api/get":
        p = (body or {}).get("path") or STATE["cfg"].get("root")
        d = _ensure(); st, hd, payload = d.gendiff(p)
        out = os.path.join("/tmp", os.path.basename(p) or "download.bin")
        open(out, "wb").write(payload)
        _log(f"gendiff {p} status={st} len={len(payload)}")
        return {"status": st, "len": len(payload), "out": out}
    if path == "/api/push":
        from . import sync_engine
        cfg = STATE["cfg"]
        local = (body or {}).get("local") or cfg.get("local") or os.path.expanduser("~/SyncLab")
        r = sync_engine.push(cfg, local, cfg.get("root"))
        _log(f"push 完成：{r['ok']}/{r['total']} 校验通过")
        return {"total": r["total"], "ok": r["ok"], "fail": r["fail"]}
    if path == "/api/sync":
        from . import sync_engine
        cfg = STATE["cfg"]
        local = (body or {}).get("local") or cfg.get("local") or os.path.expanduser("~/SyncLab")
        remote = cfg.get("root")
        acts = sync_engine.sync_plan(cfg, local, remote)
        if (body or {}).get("dry"):
            _log(f"sync 计划：{len(acts)} 个动作（dry-run）")
            return {"dry": True, "actions": len(acts), "plan": acts[:20]}
        done = sync_engine.sync_apply(cfg, local, remote, acts)
        _log(f"sync 完成：{len(done)} 个动作")
        return {"actions": len(acts), "done": done[:20]}
    if path == "/api/verify":
        from . import sync_engine
        cfg = STATE["cfg"]
        local = (body or {}).get("local") or cfg.get("local") or os.path.expanduser("~/SyncLab")
        r = sync_engine.verify(cfg, local, cfg.get("root"))
        return {"same": len(r["same"]), "diff": r["diff"], "missing": r["missing"]}
    if path == "/api/log":
        return {"log": STATE["log"][-100:]}
    return {"error": "unknown api"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, data, ctype="application/json; charset=utf-8"):
        if isinstance(data, (dict, list)):
            data = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p.startswith("/api/"):
            try: self._send(200, api(p, None))
            except Exception as e:
                traceback.print_exc(); self._send(500, {"error": str(e)})
            return
        if p == "/" or p == "/index.html":
            f = os.path.join(WEB, "index.html")
            return self._send(200, open(f, "rb").read(), "text/html; charset=utf-8")
        f = os.path.join(WEB, p.lstrip("/"))
        if os.path.isfile(f):
            ct = "image/png" if f.endswith(".png") else "text/plain; charset=utf-8"
            return self._send(200, open(f, "rb").read(), ct)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        p = self.path.split("?")[0]
        n = int(self.headers.get("content-length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        try: self._send(200, api(p, body))
        except Exception as e:
            traceback.print_exc(); self._send(500, {"error": str(e)})


def serve(cfg, port=8787, with_tray=True):
    STATE["cfg"] = cfg
    try:                              # 恢复上次开着「自动同步」的任务
        from . import auto_sync
        n = auto_sync.start_enabled(cfg)
        if n:
            print(f"[webui] 恢复了 {n} 个自动同步任务", flush=True)
    except Exception as e:
        print(f"[webui] 恢复自动同步失败：{e}", flush=True)
    if with_tray:                     # 托盘是可选的：没装 pystray 就静默降级
        try:
            from . import tray
            import webbrowser
            st = tray.start(open_ui=lambda: webbrowser.open(f"http://127.0.0.1:{port}/"))
            print(f"[webui] 托盘：{'已启动' if st.get('ok') else st.get('reason')}", flush=True)
        except Exception as e:
            print(f"[webui] 托盘启动失败：{e}", flush=True)
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    print(f"lnx-sync UI: http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
