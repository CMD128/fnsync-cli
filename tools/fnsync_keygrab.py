#!/usr/bin/env python3
"""飞牛同步：从服务端进程内存里取出当前会话密钥 K（实验机专用）。

背景：`/sync/*` 的鉴权是 `authorization: Bearer base64(nonce[12] ‖ ChaCha20-Poly1305(K, nonce, plaintext))`，
K 是每连接的 ECDH 派生结果（握手阶段协商，尚未复现）。本脚本用"已知密文 + 内存暴力匹配"
把 K 从 sync_server 进程里挖出来，供 tools/fnsync_client.py 使用。

用法（在 fnOS 上用 root 跑）：
    # 1) 先从抓包日志里拿一条 authorization（或直接给 base64）
    python3 fnsync_keygrab.py --log /tmp/sniff8.log
    python3 fnsync_keygrab.py --auth AAAAAAMAAAAAAAAA...

输出：K=64 位十六进制；导出为环境变量即可：
    export K=$(python3 fnsync_keygrab.py --log /tmp/sniff8.log | sed -n 's/^K=//p')
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

MEM_PATH = "/tmp/fnsync-srvmem.bin"


def dump_memory(pid: int, out_path: str = MEM_PATH) -> int:
    total = 0
    with open(f"/proc/{pid}/mem", "rb", 0) as mem, open(out_path, "wb") as out:
        for line in open(f"/proc/{pid}/maps"):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+)", line)
            if not m:
                continue
            lo, hi, perm = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
            if "r" not in perm or hi <= lo:
                continue
            try:
                mem.seek(lo)
                out.write(mem.read(hi - lo))
            except OSError:
                continue
            total = out.tell()
    return total


def find_pid() -> int:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            cmd = open(f"/proc/{entry}/cmdline", "rb").read().replace(b"\x00", b" ").decode()
        except OSError:
            continue
        if "sync_server" in cmd and " -r" in cmd:
            return int(entry)
    raise SystemExit("找不到 sync_server 进程")


def latest_auth(log_path: str) -> str:
    data = open(log_path, "rb").read().decode("utf-8", "replace")
    hits = re.findall(r"authorization: Bearer (\S+)", data)
    if not hits:
        raise SystemExit(f"{log_path} 里没有 authorization")
    return hits[-1]


def crack(auth_b64: str, mem_path: str = MEM_PATH) -> bytes | None:
    auth = base64.b64decode(auth_b64)
    if len(auth) < 28:
        raise SystemExit("authorization 太短")
    blob = open(mem_path, "rb").read()
    for i in range(0, len(blob) - 32, 8):
        try:
            ChaCha20Poly1305(blob[i:i + 32]).decrypt(auth[:12], auth[12:], None)
            return blob[i:i + 32]
        except Exception:
            continue
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--auth", help="一条 authorization: Bearer 后面的 base64")
    ap.add_argument("--log", help="抓包日志路径（自动取最后一条 authorization）")
    ap.add_argument("--mem", default=MEM_PATH, help="内存 dump 落盘路径")
    ap.add_argument("--reuse", action="store_true", help="复用已有的内存 dump")
    a = ap.parse_args()

    if not a.auth and not a.log:
        ap.error("需要 --auth 或 --log")

    if not a.reuse or not os.path.exists(a.mem):
        pid = find_pid()
        size = dump_memory(pid, a.mem)
        print(f"# dumped {size} bytes from pid {pid}", file=sys.stderr)

    auth = a.auth or latest_auth(a.log)
    t0 = time.time()
    key = crack(auth, a.mem)
    if not key:
        print("未命中", file=sys.stderr)
        return 1
    print(f"# {round(time.time() - t0, 1)}s", file=sys.stderr)
    print("K=" + key.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
