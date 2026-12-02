#!/usr/bin/env python3
"""sign_oracle.py —— 把 sync_server 的报错阶梯当 1-bit 预言机，暴力筛选 x-sign 的 KDF。

原理：
    服务端对 x-sign 的处理顺序固定：
        no sign  →  failed to decrypt sign header:  →  failed to verify sign  →  ...
    我们用自己的候选密钥 K 加密一个 x-sign，发过去：
        K 错 → AEAD tag 校验失败 → 日志出现 "failed to decrypt sign header"
        K 对 → 解密成功，进入下一步 → 日志出现别的（或没有该行）
    1 个候选 = 1 次连接，逐条读服务端日志判定。

    secret 每次登录都会变，所以「一次登录 → 针对该 secret 的全部候选 → 下一个」。
    服务端日志只有 root 能读，本脚本用 root 跑。

用法（在 NAS 本机）:
    sudo python3 sign_oracle.py --user cmd128 --password '<lab-password>^_^'
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac as _hmac_mod
import json
import os
import socket
import ssl
import struct
import sys
import time
import uuid

LOG_DIR = "/usr/trim/logs"


# ---------------- WebSocket ----------------
class WS:
    def __init__(self, host, port, path, headers, timeout=6.0, tls=False):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(self.sock, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode()
        req = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Version: 13",
            f"Sec-WebSocket-Key: {key}",
        ]
        req += [f"{k}: {v}" for k, v in headers.items()]
        self.sock.sendall(("\r\n".join(req) + "\r\n\r\n").encode())
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except Exception:
            pass
        head, _, self.rest = buf.partition(b"\r\n\r\n")
        self.head = head.decode("latin1", "replace")

    def send_text(self, text):
        payload = text.encode()
        header = bytearray([0x81])
        n = len(payload)
        mask = os.urandom(4)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        header += mask
        header += bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header))

    def _read_exact(self, n):
        out = self.rest[:n]
        self.rest = self.rest[n:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise EOFError
            out += chunk
        return out

    def recv_frame(self):
        b0, b1 = self._read_exact(2)
        op = b0 & 0x0F
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self._read_exact(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._read_exact(8))[0]
        return op, self._read_exact(n)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def login(host, port, user, password):
    ws = WS(host, port, "/websocket?type=main", {"Cookie": "mode=relay"})
    ws.send_text(
        json.dumps(
            {
                "req": "user.login",
                "user": user,
                "password": password,
                "stay": True,
                "deviceType": "linux",
                "deviceName": "sign-oracle",
                "did": str(uuid.uuid4()),
            }
        )
    )
    op, data = ws.recv_frame()
    ws.close()
    return json.loads(data.decode("utf-8", "replace"))


# ---------------- KDF 候选 ----------------
def _hkdf(ikm, salt, info, n=32):
    if salt is None:
        salt = b"\x00" * 32
    prk = _hmac_mod.new(salt, ikm, hashlib.sha256).digest()
    t, okm, i = b"", b"", 1
    while len(okm) < n:
        t = _hmac_mod.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:n]


def candidates(secret_b64, uid, token_b64, long_b64="", machine_id="", password=""):
    out = {}

    def add(nm, k):
        if isinstance(k, bytes) and len(k) == 32:
            out.setdefault(nm, k)

    try:
        raw = base64.b64decode(secret_b64 + "=" * ((4 - len(secret_b64) % 4) % 4))
    except Exception:
        raw = b""
    try:
        rawt = base64.b64decode(token_b64 + "=" * ((4 - len(token_b64) % 4) % 4))
    except Exception:
        rawt = b""

    bases = [("s", secret_b64.encode())]
    if raw:
        bases.append(("r", raw))
    if rawt:
        bases.append(("t", rawt))
    try:
        rawl = base64.b64decode(long_b64 + "=" * ((4 - len(long_b64) % 4) % 4))
    except Exception:
        rawl = b""
    if rawl:
        bases.append(("l", rawl))
        bases.append(("l32", rawl[:32]))
    if machine_id:
        bases.append(("m", machine_id.encode()))
    if password:
        bases.append(("p", password.encode()))
    for tag, b in bases:
        add(f"{tag}/raw", b)                      # token 解出来正好 32 字节
        add(f"{tag}/sha256", hashlib.sha256(b).digest())
        add(f"{tag}/sha256*2", hashlib.sha256(b * 2).digest())
        add(f"{tag}/md5x2", hashlib.md5(b).digest() * 2)
        add(f"{tag}/md5sha", hashlib.sha256(hashlib.md5(b).digest()).digest())
        add(f"{tag}/sha256+uid", hashlib.sha256(b + str(uid).encode()).digest())
        add(f"{tag}/uid+sha256", hashlib.sha256(str(uid).encode() + b).digest())
        if len(b) == 16:
            add(f"{tag}/pad0", b + b"\x00" * 16)
            add(f"{tag}/dup", b * 2)
    # 组合：secret 作 key、token 作数据 之类
    if raw and rawt:
        add("hmac(secret,token)", _hmac_mod.new(raw, rawt, hashlib.sha256).digest())
        add("hmac(token,secret)", _hmac_mod.new(rawt, raw, hashlib.sha256).digest())
    # 两两拼接 / 交叉哈希
    keys = list(bases)
    for i in range(len(keys)):
        for j in range(len(keys)):
            if i == j:
                continue
            (t1, b1), (t2, b2) = keys[i], keys[j]
            add(f"{t1}+{t2}/sha256", hashlib.sha256(b1 + b2).digest())
            add(f"{t1}|{t2}/hmac", _hmac_mod.new(b1, b2, hashlib.sha256).digest())
    infos = [b"", b"sign", b"x-sign", b"fnsync", b"fn-sync", b"sync", b"ecdh",
             b"pubkey", b"nas", b"secret", b"key", b"aes", b"sign_header",
             b"x-sign-header", b"header", b"encrypt", b"request"]
    for tag, b in bases:
        for info in infos:
            add(f"{tag}/hkdf[{info.decode() or '-'}]", _hkdf(b, None, info))
            add(f"{tag}/hkdf-salt0[{info.decode() or '-'}]", _hkdf(b, b"\x00", info))
    return out


# ---------------- 日志尾随 ----------------
class LogTail:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.f.seek(0, os.SEEK_END)

    def drain(self):
        data = self.f.read()
        return data.decode("utf-8", "replace")


def today_log():
    return os.path.join(LOG_DIR, "sync_server.%s.log" % time.strftime("%Y-%m-%d"))


def make_sign(K, nonce=b"\x00" * 12, pt_len=108):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    ct = ChaCha20Poly1305(K).encrypt(nonce, b"\x00" * pt_len, None)
    return base64.b64encode(nonce + ct).decode()



def control(a, tail):
    """三种对照，确认 oracle 的判定口径。"""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    probes = []
    probes.append(("无 x-sign", None))
    probes.append(("x-sign=10字节", base64.b64encode(b"\x00" * 10).decode()))
    probes.append(("x-sign=12零+随机key封108", make_sign(os.urandom(32))))
    probes.append(("x-sign=12零+全零key", make_sign(b"\x00" * 32)))
    for label, sign in probes:
        hdrs = {
            "Cookie": "mode=relay",
            "x-sessionid": str(uuid.uuid4()),
            "x-connid": str(int.from_bytes(os.urandom(8), "big") & 0x7FFFFFFFFFFFFFFF),
            "x-client": base64.b64encode(os.urandom(60)).decode(),
            "x-ws-wire-format": "protobuf",
            "x-client-version": "0.20.12",
        }
        if sign:
            hdrs["x-sign"] = sign
        tail.drain()
        try:
            ws = WS(a.host, a.sync_port, "/sync/event/register", hdrs, tls=True)
            ws.close()
        except Exception as e:
            print("  连接异常:", e)
        time.sleep(a.wait)
        chunk = tail.drain().strip()
        last = [ln for ln in chunk.splitlines() if ln.strip()][-2:]
        print(f"\n### {label}")
        for ln in last:
            print("   ", ln[:220])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--login-port", type=int, default=5666)
    ap.add_argument("--sync-port", type=int, default=5667)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--rounds", type=int, default=1, help="登录几次（每次换 secret）")
    ap.add_argument("--wait", type=float, default=0.25)
    ap.add_argument("--settle", type=float, default=0.5)
    ap.add_argument("--control", action="store_true")
    a = ap.parse_args()

    log = today_log()
    print("日志:", log)
    tail = LogTail(log)
    if a.control:
        control(a, tail)
        return 0

    hits = []
    for r in range(a.rounds):
        obj = login(a.host, a.login_port, a.user, a.password)
        secret, token, uid = obj["secret"], obj.get("token", ""), obj.get("uid", 1000)
        longt = obj.get("longToken", "")
        mid = obj.get("machineId", "")
        print(f"\n[round {r}] secret={secret} uid={uid}")
        cands = candidates(secret, uid, token, longt, mid, a.password)
        print(f"  候选 {len(cands)} 个")
        tail.drain()
        for i, (name, K) in enumerate(cands.items()):
            try:
                sign = make_sign(K)
            except Exception as e:
                print("  构造失败", name, e)
                continue
            hdrs = {
                "Cookie": "mode=relay",
                "x-sessionid": str(uuid.uuid4()),
                "x-connid": str(int.from_bytes(os.urandom(8), "big") & 0x7FFFFFFFFFFFFFFF),
                "x-client": base64.b64encode(os.urandom(60)).decode(),
                "x-ws-wire-format": "protobuf",
                "x-client-version": "0.20.12",
                "x-sign": sign,
            }
            try:
                ws = WS(a.host, a.sync_port, "/sync/event/register", hdrs, tls=True)
                ws.close()
            except Exception as e:
                print(f"  [{i}] 连接异常 {name}: {e}")
                time.sleep(a.wait)
                continue
            time.sleep(a.wait)
            chunk = tail.drain()
            if not chunk:
                verdict = "无声"
            elif "failed to decrypt sign header" in chunk:
                verdict = "密钥错"
            elif "no sign" in chunk:
                verdict = "缺sign(头没被识别)"
            else:
                verdict = "!! 进展"
                hits.append((name, K.hex(), chunk.strip()[-300:]))
            if verdict != "密钥错":
                print(f"  [{i}] {name}: {verdict}")
                if verdict.startswith("!!"):
                    print("      ", chunk.strip()[-400:])
        time.sleep(a.settle)
    print("\n===== 命中 =====")
    for h in hits:
        print(h)
    if not hits:
        print("本轮全部候选均被判为「密钥错」")
    return 0


if __name__ == "__main__":
    sys.exit(main())
