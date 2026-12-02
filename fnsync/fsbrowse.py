#!/usr/bin/env python3
"""fsbrowse.py —— GUI 的本地目录选择器（只列目录，不读文件内容）。

官方客户端的「电脑文件路径」右侧有个文件夹按钮；浏览器拿不到真实绝对路径，
所以后端列目录、前端点选，最后把绝对路径填进输入框。
"""
from __future__ import annotations

import os


def listing(path: str, limit: int = 500) -> dict:
    """返回 {ok, path, parent, dirs:[{name, path}]}；路径不可读时给出原因。"""
    p = os.path.abspath(os.path.expanduser(path or "~"))
    if not os.path.isdir(p):
        p = os.path.expanduser("~")
    dirs = []
    try:
        with os.scandir(p) as it:
            for e in it:
                try:
                    if not e.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                if e.name.startswith("."):
                    continue
                dirs.append({"name": e.name, "path": os.path.join(p, e.name)})
    except PermissionError:
        return {"ok": False, "path": p, "error": "没有读取权限"}
    except OSError as e:
        return {"ok": False, "path": p, "error": str(e)}
    dirs.sort(key=lambda x: x["name"])
    parent = os.path.dirname(p.rstrip("/")) or "/"
    return {"ok": True, "path": p, "parent": parent, "dirs": dirs[:limit],
            "truncated": len(dirs) > limit}
