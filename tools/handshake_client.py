#!/usr/bin/env python3
"""handshake_client.py —— 自研握手：用自己的 X25519 密钥对完成 /sync/event/register 握手，
拿到会话密钥 K2，然后直接调用 /sync/travel。

前提（已实测）：
  * x-sign 的 AEAD 密钥 K = Aef72m9S13^pOmz37PRh10INt2v0x#bn（32B ASCII，与 Host 头绑定）
  * x-sign 明文 = "nonce=<n>&timestamp=<ms>&sign=<64hex>"，时间戳容忍 900 s
  * x-client  = base64( nonce[12] ‖ ChaCha20-Poly1305(K, nonce, 客户端X25519公钥) )
  * 服务端首帧 = protobuf "12 3e 0a 3c" + 60B = 同样封装的服务端 X25519 公钥

用法：
  python3 handshake_client.py --mitm-log /tmp/mitm5667.log --user cmd128 --password '...' \
      [--root /vol1/1000/SyncLab] [--travel]
"""

from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KX = bytes.fromhex("41656637326d395331335e704f6d7a33375052683130494e743276307823626e")  # 32B ASCII


# ---------------- 登录 ----------------
def login(host, port, user, password):
    s = socket.create_connection((host, port), timeout=6)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        (
            "GET /websocket?type=main HTTP/1.1\r\nHost: %s:%d\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n"
            "Cookie: mode=relay\r\n\r\n" % (host, port, key)
        ).encode()
    )
    buf = b""
    s.settimeout(6)
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    _, _, rest = buf.partition(b"\r\n\r\n")
    body = json.dumps(
        {
            "req": "user.login",
            "user": user,
            "password": password,
            "stay": True,
            "deviceType": "linux",
            "deviceName": "handshake-client",
            "did": str(uuid.uuid4()),
        }
    ).encode()
    m = os.urandom(4)
    n = len(body)
    fr = bytes([0x81, 0x80 | n]) + m if n < 126 else bytes([0x81, 0xFE]) + struct.pack(">H", n) + m
    s.sendall(fr + bytes(b ^ m[i % 4] for i, b in enumerate(body)))
    data = rest
    while len(data) < 2:
        data += s.recv(4096)
    ln = data[1] & 0x7F
    off = 2
    if ln == 126:
        while len(data) < 4:
            data += s.recv(4096)
        ln = int.from_bytes(data[2:4], "big")
        off = 4
    while len(data) < off + ln:
        data += s.recv(4096)
    payload = data[off : off + ln]
    s.close()
    return json.loads(payload.decode())


# ---------------- 从 MITM 日志取一条新鲜 x-sign ----------------
def fresh_sign(logpaths, max_age_s=800):
    best = None
    for p in logpaths:
        try:
            raw = open(p, "rb").read().decode("latin1")
        except Exception:
            continue
        for m in re.finditer(r"x-sign: ([A-Za-z0-9+/=]+)", raw):
            xs = m.group(1)
            try:
                b = base64.b64decode(xs)
                pt = ChaCha20Poly1305(KX).decrypt(b[:12], b[12:], None).decode()
            except Exception:
                continue
            d = dict(x.split("=", 1) for x in pt.split("&"))
            ts = int(d.get("timestamp", "0")) / 1000.0
            age = time.time() - ts
            if 0 <= age < max_age_s and (best is None or ts > best[0]):
                best = (ts, xs, d)
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--login-port", type=int, default=5666)
    ap.add_argument("--sync-port", type=int, default=5667)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--mitm-log", action="append", default=["/tmp/mitm5667.log"])
    ap.add_argument("--connid", default="15858234583262542838")
    ap.add_argument("--max-age", type=int, default=800)
    a = ap.parse_args()

    got = fresh_sign(a.mitm_log, a.max_age)
    if not got:
        print("! 没有可用的新鲜 x-sign（需要客户端在 900 s 内连过一次，且 MITM 日志还在）")
        return 1
    _, xsign, fields = got
    print("[1] 复用新鲜 x-sign:", "nonce=%s timestamp=%s" % (fields["nonce"], fields["timestamp"]))

    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                         format=serialization.PublicFormat.Raw)
    nonce = bytes.fromhex("000000000100000000000000")
    xclient = base64.b64encode(nonce + ChaCha20Poly1305(KX).encrypt(nonce, pub, None)).decode()
    print("[2] 我方 X25519 公钥:", pub.hex())

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((a.host, a.sync_port), timeout=8)
    s = ctx.wrap_socket(raw, server_hostname="192.168.1.10")
    hdr = [
        "GET /sync/event/register HTTP/1.1",
        "Host: 192.168.1.10:5667",
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(),
        "cookie: mode=relay",
        "x-sessionid: " + str(uuid.uuid4()),
        "x-connid: " + a.connid,
        "x-client: " + xclient,
        "x-ws-wire-format: protobuf",
        "x-client-version: 0.20.11",
        "x-sign: " + xsign,
    ]
    s.sendall(("\r\n".join(hdr) + "\r\n\r\n").encode())
    buf = b""
    s.settimeout(5)
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    head, _, rest = buf.partition(b"\r\n\r\n")
    print("[3] 升级响应:", head.split(b"\r\n")[0].decode())
    if b"101" not in head.split(b"\r\n")[0]:
        print("! 升级失败")
        return 1
    # 读服务端首帧
    data = rest
    while len(data) < 66:
        d = s.recv(4096)
        if not d:
            break
        data += d
    j = data.find(b"\x12\x3e\x0a\x3c")
    if j < 0:
        print("! 没收到服务端公钥帧:", data[:40].hex())
        return 1
    blob = data[j + 4 : j + 64]
    server_pub = None
    for lo, hi in ((0, 12), (12, 24)):
        try:
            server_pub = ChaCha20Poly1305(KX).decrypt(blob[lo:hi], blob[:lo] + blob[hi:], None)
            break
        except Exception:
            pass
    if not server_pub:
        print("! 服务端公钥解不开")
        return 1
    print("[4] 服务端 X25519 公钥:", server_pub.hex())
    if len(server_pub) != 32:
        print("! 服务端公钥长度异常")
        return 1
    shared = priv.exchange(X25519PublicKey.from_public_bytes(server_pub))
    print("[5] 会话密钥 K2 =", shared.hex())

    # 保存，方便下一步用 fnsync_client.py
    tok = login(a.host, a.login_port, a.user, a.password)
    print("[6] 登录 token:", tok.get("token", "")[:24], "...  secret:", tok.get("secret"))
    with open("/tmp/handshake_result.json", "w") as f:
        json.dump({"K2": shared.hex(), "token": tok.get("token", ""), "connid": a.connid}, f)
    print("[7] 已写 /tmp/handshake_result.json")
    s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
