#!/usr/bin/env python3
"""按已逆向出的模型重建 x-sign 内层 `sign`，并可怯懦地验证任何假设。

模型（见 docs/97 §26/§27）:
    sign = sha256( a0 "_" a1 "_" a2 "_" a3 "_" a4 "_" a5 ).hex()
    a0 = 30B 常量 K30   (格式: 原文 或 Rust Debug "[78, 68, ...]")
    a1 = 时间 u128      (单位: ms / us / ns / FILETIME / s)
    a2 = nonce  u32
    a3 = 毫秒时间戳 u128
    a4 = sha256(账号级切片).hex()   ← 唯一未知
    a5 = 26B 常量 K26   (格式同 a0)

用法:
    python3 tools/sign_reconstruct.py --trace /tmp/mitm_latest.log --probe 12:34
    python3 tools/sign_reconstruct.py --trace x.log --a4-from field --db /tmp/recv_db
"""
from __future__ import annotations
import argparse, base64, hashlib, itertools, sqlite3, sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

K_AEAD = bytes.fromhex("41656637326d395331335e704f6d7a33375052683130494e743276307823626e")
K30 = "NDzZTVxnRKP8Z0jXg1VAMonaG8akvh"
K26 = "zIGtkc3dqZnJpd29qZXJqa2w7c"
TIME_UNITS = {
    "ms": lambda t: str(t),
    "us": lambda t: str(t * 1000),
    "ns": lambda t: str(t * 1000000),
    "sec": lambda t: str(t // 1000),
    "ft": lambda t: str(t * 10000 + 116444736000000000),
}

def dbg(b: bytes) -> str:
    return "[" + ", ".join(str(x) for x in b) + "]"

def samples(path):
    import re
    raw = open(path, "rb").read().decode("latin1")
    out = []
    for _, hx in re.findall(r"===== (#\d+ C->S) [\d:]+ \(\d+ bytes\) =====\n([0-9a-f]+)\n", raw):
        d = bytes.fromhex(hx)
        if not d.startswith(b"GET /sync"):
            continue
        i = d.find(b"\r\n\r\n")
        h = {}
        for line in d[:i].decode("latin1").split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                h[k.strip().lower()] = v.strip()
        blob = base64.b64decode(h.get("x-sign", "") or "")
        try:
            pt = ChaCha20Poly1305(K_AEAD).decrypt(blob[:12], blob[12:], None).decode()
        except Exception:
            continue
        f = dict(x.split("=", 1) for x in pt.split("&"))
        out.append((f["nonce"], f["timestamp"], f["sign"]))
    return out

def a4_candidates(db_path: str | None):
    """a4 = sha256(账号级切片).hex() 的候选集合。"""
    vals = []
    if db_path:
        try:
            c = sqlite3.connect(db_path)
            row = c.execute(
                "select nas_id,uid,nas_name,address,username,long_token,token,pub_key,secret,si,"
                "computer_name,fnos_version,cookie from nas_accounts").fetchone()
            names = "nas_id uid nas_name address username long_token token pub_key secret si computer_name fnos_version cookie".split()
            for n, v in zip(names, row):
                if v:
                    vals.append((n, str(v).encode()))
        except Exception as e:
            print(f"(读库失败: {e})", file=sys.stderr)
    vals += [("empty", b""), ("path", b"/sync/event/register")]
    out = {}
    for n, v in vals:
        out[f"sha({n})"] = hashlib.sha256(v).hexdigest()
    return out

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", required=True)
    ap.add_argument("--db")
    ap.add_argument("--a4", help="直接指定 a4（64 hex）")
    a = ap.parse_args()
    S = samples(a.trace)
    if len(S) < 2:
        print("样本不足（至少 2 组）", file=sys.stderr); return 1
    print(f"样本 {len(S)} 组")
    a4s = {"given": a.a4} if a.a4 else a4_candidates(a.db)
    a0s = {"raw": K30, "dbg": dbg(K30.encode())}
    a5s = {"raw": K26, "dbg": dbg(K26.encode())}
    hit = None
    for (n0, a0), (n5, a5), (n4, a4), (nu, f) in itertools.product(
            a0s.items(), a5s.items(), a4s.items(), TIME_UNITS.items()):
        ok = True
        for n, t, sg in S:
            msg = "_".join([a0, f(int(t)), n, t, a4, a5])
            if hashlib.sha256(msg.encode()).hexdigest() != sg:
                ok = False; break
        if ok:
            print(f"*** 命中 a0={n0} a5={n5} a4={n4} unit={nu}")
            hit = (n0, n5, n4, nu)
    if not hit:
        print("未命中（当前候选空间）")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
