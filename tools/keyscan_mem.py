#!/usr/bin/env python3
"""keyscan_mem.py —— 在 sync_server 进程内存里滑窗搜索「能解开抓包信封」的 32 字节密钥。

原理：x-sign / 服务端公钥 都是 "nonce12 ‖ ct ‖ tag16" 的 ChaCha20-Poly1305 信封。
若某段 32 字节内存正是那把密钥，用它解密 tag 就会通过。滑窗穷举即可，无需知道 KDF。

用法（root，在 NAS 本机）:
    python3 keyscan_mem.py --pid <sync_server pid> --stride 8 \
        --target xsign:<hex>  [--target srvpub:<hex>]

输出：命中即刻打印 key hex + 内存地址，并写到 --out。
"""

from __future__ import annotations

import argparse
import os
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def readable_regions(pid: int):
    out = []
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 2 or "r" != parts[1][0]:
                continue
            name = parts[5] if len(parts) > 5 else ""
            if name.startswith("[v") or name in ("[vsyscall]",):
                continue
            a, b = parts[0].split("-")
            start, end = int(a, 16), int(b, 16)
            if end - start > 1 << 30:      # 跳过超大异常段
                continue
            out.append((start, end, name))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--stride", type=int, default=8)
    ap.add_argument("--target", action="append", required=True,
                    help="名字:hex（信封字节，nonce12+ct+tag16）")
    ap.add_argument("--out", default="/tmp/keyscan_hits.txt")
    ap.add_argument("--max-mb", type=int, default=800)
    a = ap.parse_args()

    targets = []
    for t in a.target:
        name, hx = t.split(":", 1)
        blob = bytes.fromhex(hx)
        targets.append((name, blob[:12], blob[12:]))

    regs = readable_regions(a.pid)
    total = sum(e - s for s, e, _ in regs)
    print(f"可读段 {len(regs)} 个，合计 {total/1048576:.1f} MB，stride={a.stride}", flush=True)

    hits = []
    tried = 0
    t0 = time.time()
    budget = a.max_mb * 1048576
    done = 0
    with open(f"/proc/{a.pid}/mem", "rb", 0) as mem:
        for start, end, name in regs:
            size = end - start
            if size <= 0:
                continue
            data = b""
            done_region = 0
            CH = 64 * 1024 * 1024
            pos = start
            while done_region < size:
                want = min(CH, size - done_region)
                try:
                    mem.seek(pos)
                    data = mem.read(want)
                except Exception:
                    break
                if not data:
                    break
                done_region += len(data)
                done += len(data)
                n = len(data)
                i = 0
                while i + 32 <= n:
                    w = data[i:i + 32]
                    tried += 1
                    for tname, nonce, ct in targets:
                        try:
                            pt = ChaCha20Poly1305(w).decrypt(nonce, ct, None)
                        except Exception:
                            continue
                        addr = pos + i
                        line = (f"*** HIT target={tname} addr={addr:#x} "
                                f"key={w.hex()} pt={pt.hex()}")
                        print(line, flush=True)
                        hits.append(line)
                        with open(a.out, "a") as f:
                            f.write(line + "\n")
                    i += a.stride
                pos += len(data) - 32 if len(data) > 32 else len(data)
                if budget and done >= budget:
                    break
            if done >= budget:
                print(f"达到预算 {a.max_mb} MB，停止", flush=True)
                break
            el = time.time() - t0
            print(f"  扫到 {name or '-'} @ {start:#x}  累计 {done/1048576:.0f} MB  "
                  f"尝试 {tried}  用时 {el:.0f}s  速度 {tried/max(el,1e-9):.0f}/s", flush=True)
    print(f"完成：尝试 {tried} 次，命中 {len(hits)}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
