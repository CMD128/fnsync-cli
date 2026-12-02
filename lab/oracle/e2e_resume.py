#!/usr/bin/env python3
"""端到端续传验证：在客户端和 NAS 之间插一个 tcpcut 中继，掐断上传，看客户端能不能自己续上。

前置（在 NAS 上跑）：
    sshpass -p '...' ssh cmd128@192.168.1.10 'sh /tmp/run_cut.sh 3000000 90 once'
本地：
    python3 lab/oracle/e2e_resume.py --host 192.168.1.10 --user cmd128 --password '...' \
        --proxy 192.168.1.10:15700

判定（全部行为性，不看"没报错"）：
    1. 服务端 GET /sync/upload 报出来的 offset > 0；
    2. 客户端在一次 upload() 里自己从那个 offset 续上（progress 回调里出现 offset>0）；
    3. 落地文件逐字节等于本地内容。
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from fnsync import core as lnxsync  # noqa: E402


def make_content(n):
    out = bytearray()
    seed = b"lnxsync-e2e-resume"
    while len(out) < n:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return bytes(out[:n])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--root", default="/vol1/1000/SyncLab")
    ap.add_argument("--proxy", default="", help="host:port，tcpcut 中继")
    ap.add_argument("--name", default="_e2e_resume.bin")
    ap.add_argument("--size", type=int, default=4 * 1024 * 1024)
    a = ap.parse_args()

    cfg = {"host": a.host, "user": a.user, "password": a.password, "root": a.root}
    content = make_content(a.size)
    want = hashlib.md5(content).hexdigest()
    remote = a.root.rstrip("/") + "/" + a.name
    print(f"内容 {len(content)}B md5={want}", flush=True)

    d, ws = lnxsync.connect(cfg)
    print(f"本机 connid={d.connid}（持久化在 ~/.lnxsync/client.json，避免和官方客户端互踢）", flush=True)
    try:
        try:
            lnxsync.safe_delete(d, remote)
        except Exception:
            pass

        if a.proxy:
            host, _, port = a.proxy.partition(":")
            d.endpoint = (host, int(port or 5667))
            print(f"上传走中继 {d.endpoint}", flush=True)

        seen = []

        def on_prog(sent, total, offset):
            if not seen or offset != seen[-1][2]:
                print(f"  progress sent={sent} total={total} offset={offset}", flush=True)
            seen.append((sent, total, offset))

        st, head, body = d.upload(remote, content, int(os.path.getmtime(__file__)),
                                 version="0", on_progress=on_prog)
        print(f"upload status={st} last_upload={d.last_upload}", flush=True)
        d.endpoint = (a.host, 5667)          # 校验走直连，别让中继掺和

        ok = True
        offsets = [o for _, _, o in seen]
        resumed = [o for o in offsets if o > 0]
        print(f"{'PASS' if st == 200 else 'FAIL'}  HTTP 200")
        ok &= st == 200
        print(f"{'PASS' if resumed else 'FAIL'}  客户端自己续传过 offset={sorted(set(resumed))[-1] if resumed else 0}")
        ok &= bool(resumed)

        got = None
        for _ in range(6):
            st2, hd, back = d.gendiff(remote)
            if st2 in (200, 409) and back:
                got = hashlib.md5(back).hexdigest()
                break
            import time
            time.sleep(1.0)
        print(f"{'PASS' if got == want else 'FAIL'}  落地 md5={got}")
        ok &= got == want
        return 0 if ok else 1
    finally:
        try:
            lnxsync.safe_delete(d, remote)
        except Exception:
            pass
        try:
            ws.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
