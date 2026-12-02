#!/usr/bin/env python3
"""x-sign 内层 `sign` 字段的离线穷举器（可复现，不带任何硬编码样本）。

用法:
    python3 tools/sign_search.py --trace /tmp/mitm_latest.log
    python3 tools/sign_search.py --trace x.log --full    # 打开 2~4 元全排列

原理:
    x-sign 明文 = nonce=N&timestamp=T&sign=H；H = hex(sha256(输入))。
    本工具从 MITM 日志里解出每组 (N, T, H)，再对候选「字段组合 x 分隔符 x 算法 x key」
    做交叉验证：只有 **所有样本同时命中** 才报出来（避免单样本碰巧）。
"""
from __future__ import annotations
import argparse, base64, hashlib, hmac, itertools, re, sys
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

K_AEAD = bytes.fromhex("41656637326d395331335e704f6d7a33375052683130494e743276307823626e")
SECRET_B64 = b"TZNrSo43AGH8VzTwFQmKbw=="
K30 = b"NDzZTVxnRKP8Z0jXg1VAMonaG8akvh"
K26 = b"zIGtkc3dqZnJpd29qZXJqa2w7c"

def load_samples(path: str):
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
        if not blob:
            continue
        try:
            pt = ChaCha20Poly1305(K_AEAD).decrypt(blob[:12], blob[12:], None).decode()
        except Exception:
            continue
        f = dict(x.split("=", 1) for x in pt.split("&"))
        out.append({"n": f["nonce"], "t": f["timestamp"], "sign": f["sign"],
                    "sid": h.get("x-sessionid", ""), "cid": h.get("x-connid", ""),
                    "xc": h.get("x-client", ""), "fmt": pt.rsplit("&sign=", 1)[0]})
    return out

def components(s):
    return {
        "n": s["n"].encode(), "t": s["t"].encode(), "fmt": s["fmt"].encode(),
        "cid": s["cid"].encode(), "sid": s["sid"].encode(), "xc": s["xc"].encode(),
        "k30": K30, "k26": K26, "sec": SECRET_B64, "path": b"/sync/event/register",
    }

def keys():
    sec = base64.b64decode(SECRET_B64)
    yield "sec", sec
    yield "secs", SECRET_B64
    yield "sha(sec)", hashlib.sha256(sec).digest()
    yield "k30", K30
    yield "k26", K26

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", required=True)
    ap.add_argument("--full", action="store_true")
    a = ap.parse_args()
    S = load_samples(a.trace)
    if len(S) < 2:
        print("样本不足（至少需要 2 组）", file=sys.stderr)
        return 1
    print(f"样本 {len(S)} 组")
    C = [components(s) for s in S]
    names = list(C[0])
    maxr = 4 if a.full else 3
    hit = None
    for r in range(2, maxr + 1):
        for combo in itertools.permutations(names, r):
            for sp in (b"", b"&"):
                msgs = [sp.join(C[i][c] for c in combo) for i in range(len(S))]
                for kn, k in keys():
                    for an, fn in (("sha", lambda m: hashlib.sha256(m).hexdigest()),
                                   ("hmac", lambda m: hmac.new(k, m, hashlib.sha256).hexdigest()),
                                   ("sha_k+m", lambda m: hashlib.sha256(k + m).hexdigest())):
                        if fn(msgs[0]) != S[0]["sign"]:
                            continue
                        if all(fn(msgs[i]) == S[i]["sign"] for i in range(len(S))):
                            print(f"*** 命中: {'+'.join(combo)} sep={sp!r} key={kn} algo={an}")
                            hit = (combo, sp, kn, an)
    if not hit:
        print("未命中（当前候选空间）")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
