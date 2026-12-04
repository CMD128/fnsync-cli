#!/usr/bin/env python3
"""demo.py —— 不需要 NAS 的本地演示（`fnsync demo`）。

把协议里能离线验的几件事跑一遍并打印结果：x-sign 的封包/解包闭环、续传校验值、
过滤规则、冲突副本命名、两步验证码、mDNS 报文解析。

目的是让第一次 clone 下来的人在不碰任何设备的情况下，30 秒内看到"它确实在算这些东西"，
而不是先去找一台 NAS。
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import __version__, discovery, sign, sync_core, totp

LINE = "─" * 58


def _head(title: str, idx: int, out=None) -> None:
    print(f"\n[{idx}] {title}", file=out or sys.stdout)


def _ok(flag: bool) -> str:
    return "一致" if flag else "不一致"


def run(stream=None) -> int:
    out = stream or sys.stdout

    def p(*a, **kw):
        print(*a, file=out, **kw)

    def head(title, idx):
        _head(title, idx, out)

    p(f"fnsync {__version__} · python {sys.version.split()[0]} · {sys.platform}")
    p(LINE)

    # 1) x-sign
    head("x-sign：明文 → AEAD 套壳 → 解回来", 1)
    sid, path, nonce, ts = "demo-session", "/sync/genapply", 424242, 1700000000000
    inner = sign.compute_sign(sid, nonce, ts, path)
    blob = sign.build_x_sign(sid, path, nonce, ts)
    raw = base64.b64decode(blob)
    n12, ct = raw[:12], raw[12:]
    plain = ChaCha20Poly1305(sign.AEAD_KEY).decrypt(n12, ct, None).decode()
    p(f"    sign  = {inner}")
    p(f"    封包  = base64(12B nonce ‖ ChaCha20-Poly1305) → {len(blob)} 字节")
    p(f"    解回  = {plain}")
    p(f"    签名{_ok(plain.endswith(inner))}")

    # 2) 续传校验
    head("续传校验：md5(已上传前缀最后 4096 字节)", 2)
    content = bytes(range(256)) * 16 * 1024            # 4 MiB 可重复内容
    off = 2981888
    tail = sign.resume_checksum(content, off)
    p(f"    offset = {off}")
    p(f"    校验值 = {tail}")
    probe = list(sign.probe_offsets(content, 12288, 4096, 2))
    p(f"    向下试探（只做诊断，服务端不接受 rewind）：{[(k, v[:8] + '…') for k, v in probe]}")

    # 3) 过滤规则
    head("过滤规则（should_skip）", 3)
    rules = {"exclude_extensions": ["pst", "ink"], "min_size": 1024}
    samples = [
        (".git/config", 100, "点前缀"),
        ("a.tmp", 5000, "系统过滤"),
        ("报告（DESKTOP 的冲突副本 2026-12-02 15-30-00）.docx", 5000, "冲突副本"),
        ("a.pst", 5000, "扩展名"),
        ("small.txt", 10, "小于下限"),
        ("docs/说明.md", 2048, "正常同步"),
    ]
    for rel, size, why in samples:
        skip = sync_core.should_skip(rel, size, rules)
        p(f"    {'跳过' if skip else '同步'}  {rel}  ({why})")

    # 4) 冲突副本命名
    head("冲突副本命名（对齐官方忽略正则）", 4)
    name = sync_core.conflict_name("报告", "DESKTOP-PC", 1796200000, ".docx")
    p(f"    {name}")
    p(f"    能被官方忽略正则命中：{bool(sync_core.CONFLICT_RE.search(name))}")

    # 5) 两步验证码
    head("两步验证码（RFC 6238，本地算）", 5)
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"        # 官方测试向量的 secret
    p(f"    secret = {secret}")
    p(f"    当前码 = {totp.totp(secret)}（{totp.remaining()} 秒后刷新）")

    # 6) mDNS 报文解析
    head("mDNS 报文解析（局域网发现的解析层）", 6)
    pkt = _sample_mdns()
    recs = discovery.parse_packet(pkt)
    for name, rtype, val, _ttl in recs:
        kind = {12: "PTR", 33: "SRV", 16: "TXT", 1: "A"}.get(rtype, str(rtype))
        p(f"    [{kind}] {name} → {val}")

    p("\n" + LINE)
    p("以上全部在本地完成，不需要 NAS。要连真设备：")
    p("    fnsync discover                    # mDNS 扫同网段的 fnOS")
    p("    cp config.example.json config.json # 填 host / user / password / root")
    p("    fnsync serve --config config.json  # 浏览器打开 http://127.0.0.1:8787/")
    return 0


def _sample_mdns() -> bytes:
    """拼一条最小 mDNS 应答：SRV + TXT + A，跟真机抓到的结构一致。"""
    import struct

    def name(n: str) -> bytes:
        out = b""
        for part in n.split("."):
            if part:
                out += bytes([len(part)]) + part.encode()
        return out + b"\x00"

    svc = name("DEMO-NAS._trim._tcp.local")
    host = name("DEMO-NAS.local")
    txt = "machineId=…;inited=1;rev=1.2.1102;https=5667;modelId=0x0A9880".encode()
    txt = bytes([len(txt)]) + txt
    hdr = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0)
    body = svc + struct.pack(">HHIH", 33, 1, 120, 6 + len(host))
    body += struct.pack(">HH", 0, 0) + struct.pack(">H", 5666) + host
    body += svc + struct.pack(">HHIH", 16, 1, 120, len(txt)) + txt
    body += host + struct.pack(">HHIH", 1, 1, 120, 4) + bytes([192, 168, 1, 10])
    return hdr + body


def main(argv=None) -> int:
    return run()
