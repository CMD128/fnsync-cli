#!/usr/bin/env python3
"""find_secret_mem.py —— 在 sync_server 内存里找 24 字符 base64（客户端 secret 的形态），
并立刻用它们派生候选密钥，去试解抓包得到的 x-sign / x-client / 服务端公钥信封。

这比穷举 32 字节密钥便宜得多：候选只有几十个，派生几百种组合，秒级出结果。

用法（root）:
    python3 find_secret_mem.py --pid <pid> --targets /tmp/targets.txt
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import re
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

B64_24 = re.compile(rb"[A-Za-z0-9+/]{22}==")


def regions(pid):
    out = []
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            p = line.split()
            if len(p) < 2 or p[1][0] != "r":
                continue
            name = p[5] if len(p) > 5 else ""
            if name.startswith("[v"):
                continue
            a, b = p[0].split("-")
            out.append((int(a, 16), int(b, 16)))
    return out


def hkdf(ikm, salt, info, n=32):
    if salt is None:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    t = okm = b""
    i = 1
    while len(okm) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:n]


def derive(secret_str: bytes):
    out = {}

    def add(n, k):
        if isinstance(k, bytes) and len(k) == 32:
            out.setdefault(n, k)

    try:
        raw = base64.b64decode(secret_str)
    except Exception:
        raw = b""
    add("raw", raw)
    add("raw2", raw * 2)
    add("pad", (raw + b"\x00" * 32)[:32])
    add("sha256", hashlib.sha256(raw).digest())
    add("sha256s", hashlib.sha256(secret_str).digest())
    add("md5x2", hashlib.md5(raw).digest() * 2)
    add("md5sha", hashlib.sha256(hashlib.md5(raw).digest()).digest())
    for info in [b"", b"sign", b"x-sign", b"ecdh", b"pubkey", b"fnsync", b"sync",
                 b"nas", b"key", b"header", b"secret", b"encrypt"]:
        add(f"hkdf[{info.decode() or '-'}]", hkdf(raw, None, info))
        add(f"hkdf0[{info.decode() or '-'}]", hkdf(raw, b"\x00", info))
        add(f"hkdfs[{info.decode() or '-'}]", hkdf(raw, secret_str, info))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--targets", required=True)
    ap.add_argument("--max-mb", type=int, default=400)
    a = ap.parse_args()

    targets = []
    for line in open(a.targets):
        line = line.strip()
        if not line:
            continue
        name, hx = line.split(":", 1)
        blob = bytes.fromhex(hx)
        targets.append((name, blob[:12], blob[12:]))

    found = {}
    done = 0
    with open(f"/proc/{a.pid}/mem", "rb", 0) as mem:
        for start, end in regions(a.pid):
            size = end - start
            if size <= 0 or size > (1 << 30):
                continue
            pos = start
            while pos < end and done < a.max_mb * 1048576:
                want = min(64 * 1048576, end - pos)
                try:
                    mem.seek(pos)
                    data = mem.read(want)
                except Exception:
                    break
                if not data:
                    break
                done += len(data)
                for m in B64_24.finditer(data):
                    s = m.group()
                    found.setdefault(s, []).append(pos + m.start())
                pos += len(data)
    print(f"扫了 {done/1048576:.0f} MB，找到 {len(found)} 个不同的 24 字符 base64")

    hits = 0
    for s, addrs in found.items():
        cands = derive(s)
        for name, nonce, ct in targets:
            if len(ct) < 16:
                continue
            for cn, K in cands.items():
                try:
                    pt = ChaCha20Poly1305(K).decrypt(nonce, ct, None)
                except Exception:
                    continue
                print(f"*** HIT secret={s.decode()} addr={addrs[0]:#x} "
                      f"target={name} kdf={cn} pt={pt.hex()}")
                hits += 1
    print(f"命中 {hits}")


if __name__ == "__main__":
    sys.exit(main())
