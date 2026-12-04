#!/usr/bin/env python3
"""sync_core.py —— 同步内核：扫描 / 计划 / 执行 / 删除传播 / 断点队列。

从 sync_engine.py 拆出来的一层「纯逻辑」，不依赖 CLI 也不依赖事件循环；
`sync_engine.py` 仍然 re-export 这里的名字，所以旧调用方（webui/auto_sync/tools）不用改。

数据结构：
    Action = {"op": "upload"|"download"|"delete"|"delete-local"|"conflict",
              "rel": 相对路径, "src": 本地绝对路径, "dst": 远端绝对路径}
    state  = .lnxsync-state.json  {"files": {rel: [size, mtime]}}
    queue  = .lnxsync-pending.json {"acts": [Action, ...]}  # 上次失败、下次优先重试
"""
from __future__ import annotations
import json, os, posixpath, re, sys, time

from dataclasses import dataclass, field
from typing import TypedDict


class Action(TypedDict, total=False):
    """一条同步动作（字典在运行时仍然是 dict，这里只是把形状写清楚）。"""
    op: str          # upload | download | delete | delete-local | conflict
    rel: str         # 相对同步根的路径
    src: str         # 本地绝对路径（download 时是落地目标）
    dst: str         # 远端绝对路径
    error: str
    failed: bool


@dataclass
class SyncJob:
    """一个同步任务的三要素 + 过滤规则，避免 (cfg, local, remote, mode, rules) 到处传。"""
    cfg: dict
    local: str
    remote: str
    mode: str = "two-way"
    rules: dict = field(default_factory=dict)

    def normalized(self) -> "SyncJob":
        return SyncJob(self.cfg, os.path.abspath(os.path.expanduser(self.local)),
                       self.remote, self.mode, self.rules or {})

    def plan(self):
        acts = sync_plan(self.cfg, self.local, self.remote, self.mode, self.rules)
        if self.mode == "two-way":
            acts += plan_deletes(self.cfg, self.local, self.remote)
        return acts

    def apply(self, acts, dry=False):
        return sync_apply(self.cfg, self.local, self.remote, acts, dry=dry)


STATE_NAME = ".lnxsync-state.json"
SYS_EXT = {"tmp", "temp"}
# 官方客户端忽略"冲突副本"用的正则（从 fn-sync-client.exe 里抠出来的），
# 我们用同一套命名，也照它忽略别人的副本，避免两边互相传播冲突文件。
CONFLICT_RE = re.compile(r"冲突副本|Conflicted Copy|\u306e\u7af6\u5408\u30b3\u30d4\u30fc|\.crdownload$",
                         re.IGNORECASE)


def conflict_name(base: str, host: str, ts: float | None = None, ext: str = "") -> str:
    """生成冲突副本名：`报告（DESKTOP 的冲突副本 2026-12-02 15-30-00）.docx`。

    官方在 uploader.rs 里按语言拼 `{name} - {host} - Conflicted Copy {date}` /
    `{name} 的冲突副本 {date}` / `{name} の競合コピー {date}`，共同点是都带这几个词之一，
    而它自己又用 `.*冲突副本.*|.*Conflicted Copy.*|.*の競合コピー.*` 忽略这类文件。
    所以只要名字里带「冲突副本」，两边就不会互相追着同步。
    """
    import time as _t
    stamp = _t.strftime("%Y-%m-%d %H-%M-%S", _t.localtime(ts or _t.time()))
    safe_host = (host or "linux").replace("/", "_").replace("（", "_").replace("）", "_")
    return f"{base}（{safe_host} 的冲突副本 {stamp}）{ext}"
PENDING_NAME = ".lnxsync-pending.json"

def scan_local(root: str) -> dict:
    """递归扫描本地目录，返回 {相对路径: (size, mtime, is_dir)}"""
    out = {}
    root = os.path.abspath(os.path.expanduser(root))
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root)
        if rel != ".":
            out[rel.replace(os.sep, "/") + "/"] = (0, int(os.path.getmtime(base)), True)
        for f in files:
            p = os.path.join(base, f)
            try:
                st = os.stat(p)
            except OSError:
                continue
            k = os.path.relpath(p, root).replace(os.sep, "/")
            out[k] = (st.st_size, int(st.st_mtime), False)
    return out

def push(cfg: dict, local_root: str, remote_root: str, dry: bool = False) -> dict:
    """把本地目录镜像到远端：逐文件 upload 并校验 md5。"""
    import hashlib, os as _os, posixpath
    from . import core as lnxsync
    local_root = _os.path.abspath(_os.path.expanduser(local_root))
    files = []
    for base, dirs, fs in _os.walk(local_root):
        for f in fs:
            p = _os.path.join(base, f)
            rel = _os.path.relpath(p, local_root).replace(_os.sep, "/")
            files.append((p, rel))
    d, ws = lnxsync.connect(cfg)
    ok = fail = 0; details = []
    try:
        for p, rel in files:
            data = open(p, "rb").read()
            rpath = posixpath.join(remote_root, rel)
            md5 = hashlib.md5(data).hexdigest()
            if dry:
                details.append({"rel": rel, "md5": md5, "op": "would-upload"}); ok += 1; continue
            st, hd, body = d.upload(rpath, data, int(_os.path.getmtime(p)))
            got = None
            for _ in range(4):
                st2, hd2, back = d.gendiff(rpath)
                if st2 in (200, 409) and len(back) == len(data):
                    got = hashlib.md5(back).hexdigest(); break
                import time as _t; _t.sleep(0.3)
            good = (st == 200 and got == md5)
            ok += 1 if good else 0; fail += 0 if good else 1
            details.append({"rel": rel, "md5": md5, "remote": got, "status": st, "ok": good})
    finally:
        try: ws.close()
        except Exception: pass
    return {"total": len(files), "ok": ok, "fail": fail, "details": details}

def _keep_mode(old_path, new_path):
    """把旧文件的权限位搬到新写的临时文件上（远端不传 mode，只能就地保）。

    只做"不倒退"这一件事：本地原本是 0755 的脚本，被覆盖后不该变成 0644。
    """
    import os as _os
    import stat as _stat
    try:
        if _os.path.exists(old_path):
            mode = _stat.S_IMODE(_os.stat(old_path).st_mode)
            _os.chmod(new_path, mode)
    except OSError:
        pass


def _prog(key, fn, *a, **kw):
    """写进度表；没有 key 或进度表出错都不影响同步。"""
    if not key:
        return
    try:
        from . import progress
        getattr(progress, fn)(key, *a, **kw)
    except Exception:
        pass

def _ext(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""

def should_skip(rel, size, rules):
    """按官方过滤规则判断是否跳过。rules 缺省=只过滤 tmp/temp。"""
    r = rules or {}
    name = rel.rsplit("/", 1)[-1]
    if _ext(name) in SYS_EXT:
        return True
    if CONFLICT_RE.search(name):
        return True          # 冲突副本不参与同步（和官方同样的正则）
    if r.get("exclude_dot_prefix", True):
        if any(part.startswith(".") for part in rel.split("/")):
            return True
    inc = [x.strip("/") for x in (r.get("include_prefixes") or []) if x.strip()]
    if inc and not any(rel == p or rel.startswith(p + "/") for p in inc):
        return True          # 只同步选定子目录
    exc = [x.strip("/") for x in (r.get("exclude_prefixes") or []) if x.strip()]
    if any(rel == p or rel.startswith(p + "/") for p in exc):
        return True          # 排除指定子目录
    exts = [e.lower().lstrip(".") for e in (r.get("exclude_extensions") or [])]
    if exts and _ext(name) in exts:
        return True
    mn = r.get("min_size"); mx = r.get("max_size")
    if mn is not None and size < int(mn):
        return True
    if mx is not None and int(mx) > 0 and size > int(mx):
        return True
    return False

def _remote_tree(d, cfg, remote_root, rules=None):
    """用 travel 清单得到远端文件树 {相对路径: (size, mtime)}。"""
    from . import travel_parse as TP
    st, hd, blob = d.travel()
    if st != 200 or not blob:
        return {}
    try:
        ents = TP.parse(TP.decrypt_manifest(d.key, blob))
    except Exception:
        return {}
    out = {}
    root = remote_root.rstrip("/")
    for e in ents:
        p = e.get("path") or ""
        if not p.startswith(root + "/"):
            continue
        rel = p[len(root) + 1:]
        if e.get("size") is None:
            continue
        if should_skip(rel, e["size"], rules):
            continue                      # 远端也要过过滤器（选择性同步/扩展名/大小）
        out[rel] = (e["size"], e.get("mtime") or 0)
    return out

def _load_dirs(local_root):
    """已确认建过的远端目录集合（travel 清单里没有目录，只能本地记账）。"""
    st = _load_state(local_root)
    d = st.get("dirs")
    return set(d) if isinstance(d, list) else set()

def sync_plan(cfg, local_root, remote_root, mode="two-way", rules=None):
    """双向比对：本地扫描 + 远端 travel 清单。"""
    import hashlib, os as _os, posixpath
    from . import core as lnxsync
    local_root = _os.path.abspath(_os.path.expanduser(local_root))
    d, ws = lnxsync.connect(cfg)
    acts = []
    try:
        rtree = _remote_tree(d, cfg, remote_root, rules)
        ltree = {}
        ldirs = []
        for base, dirs, fs in _os.walk(local_root):
            for dn in dirs:
                drel = _os.path.relpath(_os.path.join(base, dn), local_root).replace(_os.sep, "/")
                if should_skip(drel, 0, rules):
                    continue
                ldirs.append(drel)
            for f in fs:
                p = _os.path.join(base, f)
                rel = _os.path.relpath(p, local_root).replace(_os.sep, "/")
                if rel == STATE_NAME: continue
                sz = _os.path.getsize(p)
                if should_skip(rel, sz, rules): continue
                ltree[rel] = (sz, int(_os.path.getmtime(p)), p)
        try:
            _st = json.load(open(_os.path.join(local_root, STATE_NAME)))
            prev = _st.get("files", {}) if isinstance(_st.get("files", {}), dict) else {}
        except Exception:
            prev = {}
        if mode in ("two-way", "upload-only"):
            known = _load_dirs(local_root)
            for drel in sorted(ldirs, key=lambda x: x.count("/")):
                if drel in known:
                    continue
                acts.append({"op": "mkdir", "rel": drel,
                             "dst": posixpath.join(remote_root, drel)})
        for rel, (lsz, lmt, lp) in ltree.items():
            dst = posixpath.join(remote_root, rel)
            if rel not in rtree:
                if mode == "two-way" and rel in prev:
                    continue          # 远端已删除且之前同步过 → 交给 delete-local
                if mode in ("two-way", "upload-only"):
                    acts.append({"op": "upload", "rel": rel, "src": lp, "dst": dst})
                continue
            rsz, rmt = rtree[rel]
            # 只看大小会漏掉"同尺寸但内容变了"（改一个字节就踩过）；
            # 大小一致且远端不比本地旧才认为已同步（留 1s 容忍时钟抖动）。
            if rsz == lsz and int(rmt or 0) >= int(lmt) - 1:
                continue
            if mode == "upload-only":
                acts.append({"op": "upload", "rel": rel, "src": lp, "dst": dst}); continue
            if mode == "download-only":
                acts.append({"op": "download", "rel": rel, "src": lp, "dst": dst}); continue
            pv = prev.get(rel)
            pv_mt = pv[1] if isinstance(pv, list) and len(pv) > 1 else None
            local_changed = pv_mt is None or lmt > pv_mt
            remote_changed = pv_mt is None or rmt > pv_mt
            if local_changed and remote_changed:
                acts.append({"op": "conflict", "rel": rel, "src": lp, "dst": dst})
            elif lmt > rmt:
                acts.append({"op": "upload", "rel": rel, "src": lp, "dst": dst})
            else:
                acts.append({"op": "download", "rel": rel, "src": lp, "dst": dst})
        for rel in list(prev.keys()):
            if rel in rtree or rel not in ltree:
                continue
            if mode != "two-way":
                continue
            acts.append({"op": "delete-local", "rel": rel,
                         "src": ltree[rel][2],
                         "dst": posixpath.join(remote_root, rel)})
        for rel in rtree:
            if rel in ltree or rel.endswith("/"):
                continue
            if mode in ("two-way", "download-only"):
                acts.append({"op": "download", "rel": rel,
                             "src": _os.path.join(local_root, rel),
                             "dst": posixpath.join(remote_root, rel)})
    finally:
        try: ws.close()
        except Exception: pass
    # 断点续传：上次失败的动作优先插回计划（同一 rel 以新计划为准）
    try:
        seen = {a.get("rel") for a in acts}
        for a in load_pending(local_root):
            if a.get("rel") not in seen:
                acts.insert(0, a)
    except Exception:
        pass
    return acts

def _load_state(local_root):
    import json as _j, os as _os
    try:
        return _j.load(open(_os.path.join(_os.path.abspath(_os.path.expanduser(local_root)), STATE_NAME)))
    except Exception:
        return {"files": {}}

def _save_state(local_root, files, dirs=None):
    import json as _j, os as _os
    root = _os.path.abspath(_os.path.expanduser(local_root))
    path = _os.path.join(root, STATE_NAME)
    if dirs is None:                       # 没给就保留原来的目录记账
        try:
            dirs = _j.load(open(path)).get("dirs") or []
        except Exception:
            dirs = []
    _j.dump({"files": files, "dirs": sorted(set(dirs)), "ts": int(__import__("time").time())},
            open(path, "w"))

def _add_dirs(local_root, new_dirs):
    """记下已经建成功的远端目录，下一轮就不重复 mkdir。"""
    import json as _j, os as _os
    root = _os.path.abspath(_os.path.expanduser(local_root))
    path = _os.path.join(root, STATE_NAME)
    try:
        st = _j.load(open(path))
    except Exception:
        st = {}
    cur = set(st.get("dirs") or [])
    cur.update(new_dirs)
    st["dirs"] = sorted(cur)
    st.setdefault("files", {})
    _j.dump(st, open(path, "w"))

class DeleteGuardError(RuntimeError):
    """删除量异常（多半是本地被清空或盘没挂上），拒绝执行。"""

def plan_deletes(cfg, local_root, remote_root, max_ratio=0.2, min_keep=5):
    """删除传播：上次同步过、本地已删、远端仍在 → 计划删除远端。

    带闸：一次要删的数量超过 max(min_keep, 上次记录数 × max_ratio) 就抛
    DeleteGuardError，避免"本地目录被 mv 走/盘没挂上"把 NAS 整片删掉。
    """
    import os as _os, posixpath
    from . import core as lnxsync
    local_root = _os.path.abspath(_os.path.expanduser(local_root))
    st = _load_state(local_root)
    prev = set(st.get("files", []))
    if not prev:
        return []
    local_now = set()
    for base, dirs, fs in _os.walk(local_root):
        for f in fs:
            rel = _os.path.relpath(_os.path.join(base, f), local_root).replace(_os.sep, "/")
            if rel != STATE_NAME:
                local_now.add(rel)
    victims = sorted(prev - local_now)
    if prev and victims:
        limit = max(min_keep, int(len(prev) * max_ratio))
        if len(victims) > limit:
            raise DeleteGuardError(
                f"删除闸：本轮想删 {len(victims)}/{len(prev)} 个远端文件，超过上限 {limit}"
                f"（本地是否被清空或未挂载？）。拒绝执行，先人工确认。")
    d, ws = lnxsync.connect(cfg)
    acts = []
    try:
        for rel in victims:
            rpath = posixpath.join(remote_root, rel)
            s2, hd, back = d.gendiff(rpath)
            if s2 in (200, 409):
                acts.append({"op": "delete", "rel": rel, "dst": rpath})
    finally:
        try: ws.close()
        except Exception: pass
    return acts

def _retry(fn, attempts=3, base=0.5):
    """指数退避重试：返回 (ok, result_or_error, tries)。"""
    import time as _t
    last = None
    for i in range(attempts):
        try:
            r = fn()
            if isinstance(r, tuple) and r and isinstance(r[0], int) and r[0] in (200, 206, 409):
                return True, r, i + 1
            last = r
        except Exception as e:
            last = e
        if i < attempts - 1:
            _t.sleep(base * (2 ** i))
    return False, last, attempts

def _pending_path(local_root):
    import os as _os
    return _os.path.join(_os.path.abspath(_os.path.expanduser(local_root)), PENDING_NAME)

def load_pending(local_root):
    """读上次没做完的动作（文件级断点续传用）。"""
    import json as _j
    try:
        return _j.load(open(_pending_path(local_root))).get("acts", [])
    except Exception:
        return []

def save_pending(local_root, acts):
    import json as _j
    p = _pending_path(local_root)
    try:
        if not acts:
            import os as _os
            if _os.path.exists(p):
                _os.remove(p)
            return
        _j.dump({"acts": acts, "ts": int(__import__("time").time())},
                open(p, "w"), ensure_ascii=False)
    except Exception:
        pass

def _concurrency(default: int = 4) -> int:
    """并发度：settings.concurrency，1 表示退回串行，上限 8。"""
    try:
        from . import tasks
        n = int((tasks.load_settings() or {}).get("concurrency") or default)
    except Exception:
        n = default
    return max(1, min(8, n))


def sync_apply(cfg, local_root, remote_root, acts, dry=False, key=None):
    """执行计划。conflict：远端改名保留双份，再把本地版本上传上去。

    dry=True：只回显将要做什么，**不产生任何 upload / delete / 本地写入**。
    key：进度表的键（任务 id），给了就更新 `progress`，GUI 的进度条读它。

    并发：上传/下载/冲突这些"一个文件一件事"的动作并行跑（`settings.concurrency`，
    默认 4）；mkdir / delete / delete-local 仍然顺序执行——它们有先后依赖，
    而且删除本来就要一件一件确认。
    """
    import os as _os, posixpath, threading, time as _t, socket as _s
    from . import core as lnxsync

    if dry:
        plan = [{"rel": a.get("rel"), "op": a.get("op"), "dst": a.get("dst"), "dry": True}
                for a in acts]
        for p in plan:
            print(f"[dry] {p['op']:12s} {p['rel']}", flush=True)
        return plan

    def _p(fn, *a, **kw):
        """进度表永远不能把同步搞挂。"""
        if not key:
            return
        try:
            from . import progress
            getattr(progress, fn)(key, *a, **kw)
        except Exception:
            pass

    tot_b = 0
    for a in acts:
        src = a.get("src")
        try:
            if a.get("op") != "delete-local" and src and _os.path.exists(src):
                tot_b += _os.path.getsize(src)
        except OSError:
            pass
    _p("begin", len(acts), tot_b, phase="apply", msg="准备执行")

    def _on_prog(sent, total, offset):
        _p("bytes_done", sent, total, offset)

    def _on_chunk(n):
        try:
            from . import limits
            limits.throttle("upload", n)
        except Exception:
            pass

    host = _s.gethostname().split(".")[0][:12]

    def _one(a, d):
        """跑一个动作并返回结果记录（None 表示不需要记录）。"""
        rel, dst = a["rel"], a["dst"]
        src = a.get("src")
        _sz = 0
        try:
            if a["op"] != "delete-local" and src and _os.path.exists(src):
                _sz = _os.path.getsize(src)
        except OSError:
            _sz = 0
        _p("file_start", rel, _sz)
        if a["op"] not in ("delete-local", "download", "delete", "conflict", "mkdir") \
                and not (src and _os.path.exists(src)):
            return {"rel": rel, "op": a["op"], "failed": True,
                    "error": "本地源文件不存在（已记入断点队列）"}
        if a["op"] == "mkdir":
            st, hd, body = d.mkdir(dst)
            ok = st in (200, 201, 204)
            if ok:
                _add_dirs(local_root, [rel])
            _p("file_done", rel, 0)
            return {"rel": rel, "op": "mkdir", "status": st, "failed": not ok}
        if a["op"] == "delete-local":
            import shutil, time as _t2
            trash = _os.path.join(_os.path.dirname(src), ".lnxsync-trash",
                                  _t2.strftime("%Y%m%d-%H%M%S"))
            _os.makedirs(trash, exist_ok=True)
            dstf = _os.path.join(trash, rel.replace("/", "_"))
            try:
                shutil.move(src, dstf)
                rec = {"rel": rel, "op": "delete-local", "backup": dstf}
            except Exception as e:
                rec = {"rel": rel, "op": "delete-local", "error": str(e)}
            _p("file_done", rel, 0)
            return rec
        if a["op"] == "download":
            ok, res, tries = _retry(lambda: d.gendiff(dst))
            if not ok:
                _p("file_done", rel, 0)
                return {"rel": rel, "op": "download", "failed": True, "tries": tries,
                        "error": str(res)[:120]}
            st, hd, back = res
            if st in (200, 409) and back:
                _os.makedirs(_os.path.dirname(src) or ".", exist_ok=True)
                part = src + ".lnxpart"
                with open(part, "wb") as f:
                    f.write(back)
                _keep_mode(src, part)
                _os.replace(part, src)          # 原子落地：中断只留 .lnxpart
                _p("file_done", rel, len(back))
                return {"rel": rel, "op": "download", "len": len(back)}
            _p("file_done", rel, 0)
            return {"rel": rel, "op": "download", "status": st}
        if a["op"] == "delete":
            st, body = lnxsync.safe_delete(d, dst)
            _p("file_done", rel, 0)
            return {"rel": rel, "op": "delete", "status": st}
        if a["op"] == "conflict":
            base, ext = _os.path.splitext(posixpath.basename(dst))
            keep = posixpath.join(posixpath.dirname(dst),
                                  conflict_name(base, host, _t.time(), ext))
            st, hd, back = d.gendiff(dst)
            if st in (200, 409) and back:
                d.upload(keep, back)
            _p("file_done", rel, 0)
            return {"rel": rel, "op": "conflict", "kept_as": keep}
        # 剩下的就是 upload（以及计划里未知但带 src 的动作）
        data = open(src, "rb").read()
        ver = "0"
        stv, hdv, _b = d.gendiff(dst)
        if stv in (200, 409):
            ver = (hdv.get("x-version") or hdv.get("x-sync-content-version") or "0")
        note = {}
        ok, res, tries = _retry(lambda: d.upload(dst, data, int(_os.path.getmtime(src)),
                                                version=ver, on_progress=_on_prog,
                                                on_chunk=_on_chunk, note=note))
        if not ok:
            _p("file_done", rel, 0)
            return {"rel": rel, "op": "upload", "failed": True, "tries": tries,
                    "error": str(res)[:120]}
        lu = note or {}
        rec = {"rel": rel, "op": "upload", "status": res[0]}
        if lu.get("resumed"):
            rec["resumed_from"] = lu.get("offset")      # 这一条是续传成功的
            rec["note"] = lu.get("note")
        _p("file_done", rel, _sz)
        return rec

    d, ws = lnxsync.connect(cfg)
    done, failed = [], []
    lock = threading.Lock()

    def _add(rec):
        if rec:
            with lock:
                done.append(rec)

    SEQ = ("mkdir", "delete", "delete-local")
    seq = [a for a in acts if a.get("op") in SEQ]
    par = [a for a in acts if a.get("op") not in SEQ]
    workers = _concurrency() if par else 1
    try:
        for a in seq:                      # 先建目录、先删，再并行搬文件
            _add(_one(a, d))
        if par and workers > 1:
            # 共用同一个 Session：鉴权头每次请求现算，上传/下载各自开 socket，
            # 所以线程安全；真正的共享可变状态（last_upload）已经用 per-call note 隔离了。
            from concurrent.futures import ThreadPoolExecutor, as_completed
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fnsync") as ex:
                futs = [ex.submit(_one, a, d) for a in par]
                for f in as_completed(futs):
                    try:
                        _add(f.result())
                    except Exception as e:
                        _add({"rel": "?", "op": "?", "failed": True, "error": str(e)[:120]})
        else:
            for a in par:
                _add(_one(a, d))
    finally:
        try:
            ws.close()
        except Exception:
            pass
        # 文件级断点：把失败的动作留给下次优先重试
        for x in done:
            if x.get("failed") or x.get("error"):
                failed.append({"rel": x.get("rel"), "op": x.get("op"),
                               "dst": posixpath.join(remote_root, x.get("rel") or "")})
        try:
            still = [a for a in acts if a.get("rel") in {f["rel"] for f in failed}]
            save_pending(local_root, still)
        except Exception:
            pass
        _p("finish", not failed,
           (f"{len(acts)} 个动作，{len(failed)} 个失败" if failed else f"{len(acts)} 个动作完成"))
    return done


def pull_one(cfg, local_root, remote_root, rel, key=None):
    """按需同步：只把远端的一个文件拉到本地（GUI 里点"按需拉取"用）。"""
    import os as _os, posixpath
    from . import core as lnxsync
    rel = rel.lstrip("/")
    if ".." in rel.split("/"):
        return {"ok": False, "error": "非法路径"}
    _prog(key, "begin", 1, 0, phase="pull", msg=f"拉取 {rel}")
    _prog(key, "file_start", rel, 0)
    d, ws = lnxsync.connect(cfg)
    try:
        dst = posixpath.join(remote_root, rel)
        st, hd, body = d.gendiff(dst)
        if st not in (200, 409) or body is None:
            return {"ok": False, "status": st, "error": "远端没有这个文件"}
        p = _os.path.join(local_root, rel)
        _os.makedirs(_os.path.dirname(p) or ".", exist_ok=True)
        part = p + ".lnxpart"
        with open(part, "wb") as f:
            f.write(body)
        _keep_mode(p, part)
        _os.replace(part, p)
        _prog(key, "file_done", rel, len(body))
        _prog(key, "finish", True, f"{rel} {len(body)} 字节")
        return {"ok": True, "rel": rel, "bytes": len(body)}
    finally:
        try: ws.close()
        except Exception: pass

def remote_list(cfg, remote_root, rules=None, sub=""):
    """列远端同步根下的文件，返回 [{rel, size, mtime}]（按路径排序）。

    按需同步的浏览器用；`sub` 给前缀就只列那棵子树（不递归展开目录本身）。
    """
    from . import core as lnxsync
    d, ws = lnxsync.connect(cfg)
    try:
        tree = _remote_tree(d, cfg, remote_root, rules)
    finally:
        try: ws.close()
        except Exception: pass
    prefix = (sub or "").strip("/")
    out = []
    for rel, (size, mtime) in tree.items():
        if prefix and not (rel == prefix or rel.startswith(prefix + "/")):
            continue
        out.append({"rel": rel, "size": size, "mtime": mtime})
    out.sort(key=lambda x: x["rel"])
    return out

def remote_dirs(cfg, remote_root, rules=None, limit=2000):
    """远端有哪些目录（从文件路径反推前缀）。选择性同步的勾选树用。"""
    out = set()
    for f in remote_list(cfg, remote_root, rules):
        parts = f["rel"].split("/")[:-1]
        for i in range(1, len(parts) + 1):
            out.add("/".join(parts[:i]))
        if len(out) >= limit:
            break
    return sorted(out)[:limit]


def pull_tree(cfg, local_root, remote_root, rel, key=None):
    """按需同步：把远端目录 rel 整棵拉到本地（逐个文件 gendiff + 原子落地）。"""
    import os as _os, posixpath
    from . import core as lnxsync
    base = (rel or "").strip("/")
    files = remote_list(cfg, remote_root, None, sub=base)
    if not files:
        return {"ok": 0, "fail": 0, "total": 0, "error": "远端没有这个目录"}
    _prog(key, "begin", len(files), 0, phase="pull", msg=f"拉取 {base or '根目录'}")
    ok = fail = 0
    d, ws = lnxsync.connect(cfg)
    try:
        for f in files:
            r = f["rel"]
            _prog(key, "file_start", r, f.get("size") or 0)
            st, hd, body = d.gendiff(posixpath.join(remote_root, r))
            if st not in (200, 409) or body is None:
                fail += 1
                _prog(key, "file_done", r, 0)
                continue
            p = _os.path.join(local_root, r)
            _os.makedirs(_os.path.dirname(p) or ".", exist_ok=True)
            part = p + ".lnxpart"
            with open(part, "wb") as fh:
                fh.write(body)
            _keep_mode(p, part)
            _os.replace(part, p)                    # 原子落地：中断只留 .lnxpart
            ok += 1
            _prog(key, "file_done", r, len(body))
    finally:
        try: ws.close()
        except Exception: pass
        _prog(key, "finish", True, f"拉取 {ok}/{len(files)} 个文件")
    return {"ok": ok, "fail": fail, "total": len(files)}

def verify(cfg: dict, local_root: str, remote_root: str) -> dict:
    """逐文件对比本地与远端（走 gendiff），输出差异清单。"""
    import hashlib, os as _os, posixpath
    from . import core as lnxsync
    local_root = _os.path.abspath(_os.path.expanduser(local_root))
    d, ws = lnxsync.connect(cfg)
    same, diff, missing = [], [], []
    try:
        for base, dirs, fs in _os.walk(local_root):
            for f in fs:
                p = _os.path.join(base, f)
                rel = _os.path.relpath(p, local_root).replace(_os.sep, "/")
                data = open(p, "rb").read()
                rpath = posixpath.join(remote_root, rel)
                st, hd, back = d.gendiff(rpath)
                if st not in (200, 409) or not back:
                    missing.append(rel); continue
                (same if hashlib.md5(back).digest() == hashlib.md5(data).digest() else diff).append(rel)
    finally:
        try: ws.close()
        except Exception: pass
    return {"same": same, "diff": diff, "missing": missing}

def apply_remote_rename(local_root, remote_root, src, dst):
    """NAS 端改名 src→dst 时，本地直接改名，省掉"删本地 + 重新下载"。

    只在：两条路径都在 remote_root 下、本地 src 存在、本地 dst 不存在 时动手。
    返回 (ok, message)，失败不抛异常（改不动就让后面的全量计划兜底）。
    """
    import os as _os
    # WS 事件里的路径是 bytes（如 b'/vol1/...'），这里统一成 str，
    # 否则 startswith 会抛 "startswith first arg must be bytes"。
    if isinstance(src, (bytes, bytearray)):
        src = src.decode("utf-8", "replace")
    if isinstance(dst, (bytes, bytearray)):
        dst = dst.decode("utf-8", "replace")
    root = remote_root.rstrip("/")
    if not (src.startswith(root + "/") and dst.startswith(root + "/")):
        return False, "路径不在远程根下"
    lsrc = _os.path.join(local_root, src[len(root) + 1:])
    ldst = _os.path.join(local_root, dst[len(root) + 1:])
    if not _os.path.exists(lsrc):
        return False, "本地没有源文件，交给常规计划"
    if _os.path.exists(ldst):
        return False, "本地目标已存在，交给常规计划（会判定冲突/覆盖）"
    try:
        _os.makedirs(_os.path.dirname(ldst) or ".", exist_ok=True)
        _os.replace(lsrc, ldst)
    except OSError as e:
        return False, f"本地改名失败：{e}"
    return True, f"{lsrc} -> {ldst}"

def _snapshot_local(local_root, rules=None):
    """本地快照 {rel: [size, mtime]}，与 .lnxsync-state.json 的 files 形状一致。"""
    import os as _os
    out = {}
    root = _os.path.abspath(_os.path.expanduser(local_root))
    for base, dirs, fs in _os.walk(root):
        for f in fs:
            fp = _os.path.join(base, f)
            rel = _os.path.relpath(fp, root).replace(_os.sep, "/")
            if rel == STATE_NAME:
                continue
            try:
                sz = _os.path.getsize(fp)
            except OSError:
                continue
            if rules and should_skip(rel, sz, rules):
                continue
            out[rel] = [sz, int(_os.path.getmtime(fp))]
    return out
