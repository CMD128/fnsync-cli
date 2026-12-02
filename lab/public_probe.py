#!/usr/bin/env python3
"""公网数据面探针：拿一个已有 token，走 FN ID / 自定义地址，验证握手 + travel + gendiff。

用法（token 从已登录的官方客户端或 NAS 网页里取）：

    FN_TOKEN=xxxx python3 lab/public_probe.py --host demo-nas.fnos.net --root /vol1/1000

也可以先解析 FN ID：

    FN_TOKEN=xxxx python3 lab/public_probe.py --fnid demo-nas --root /vol1/1000

它只做三件事：X25519 握手、travel、gendiff 一个小文件。不改任何远端状态。
"""
from __future__ import annotations

import argparse
import os
import sys
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fnsync import core, fnid  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fnid", default="")
    ap.add_argument("--host", default="")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--root", required=True, help="远端同步根，例如 /vol1/1000")
    ap.add_argument("--file", default="", help="要 gendiff 的文件（留空自动挑清单里第一个）")
    ap.add_argument("--uid", type=int, default=1000)
    ap.add_argument("--connid", default="")
    a = ap.parse_args()

    token = os.environ.get("FN_TOKEN", "").strip()
    if not token:
        print("缺少 FN_TOKEN 环境变量（把已登录客户端的 token 传进来）")
        return 2

    host, port = a.host, a.port
    if a.fnid:
        r = fnid.resolve(a.fnid)
        host, port = r["host"], r["port"]
        print(f"FN ID 解析: {r['address']}")

    connid = a.connid or str(uuid.uuid4().int >> 1)
    print(f"目标 {host}:{port}  connid={connid}")
    try:
        key, ws = core.handshake(host, str(uuid.uuid4()), connid, port)
    except Exception as e:
        print(f"握手失败: {type(e).__name__}: {e}")
        return 1
    print(f"握手 OK，会话密钥 {len(key)} 字节")
    d = core.Session(host, key, token, connid, a.root, a.uid,
                     http_port=port, data_port=port)
    try:
        st, hd, body = d.travel()
        print(f"travel: {st} {len(body or b'')} 字节")
        if st != 200:
            print(f"  响应头: { {k: v for k, v in (hd or {}).items() if k.lower().startswith('x-')} }")
            return 1
        target = a.file
        if not target:
            from fnsync import travel_parse as TP
            ents = TP.parse(TP.decrypt_manifest(d.key, body))
            files = [e for e in ents if e.get("size") is not None and e.get("size") < 4096]
            target = (files or ents)[0]["path"]
        st2, hd2, b2 = d.gendiff(target)
        print(f"gendiff {target}: {st2} {len(b2 or b'')} 字节 result={((hd2 or {}).get('x-result'))}")
        return 0 if st2 in (200, 409) else 1
    finally:
        try:
            ws.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
