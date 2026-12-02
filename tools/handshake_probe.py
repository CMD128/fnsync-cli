#!/usr/bin/env python3
"""飞牛同步 握手探针：登录 → 取 secret → 开 /sync/event/register → 抓服务端首帧
→ 用 secret 派生的候选密钥尝试解开「加密的 server pubkey」。

依据（客户端字符串表实测）：
    failed to decrypt server pub key / not a encrypted server pub key
    failed to encrypt client pubkey / ECDH key exchange failed
    handshake completed: nasid= , wire_format= , svr: , server settings:
    Cookie: mode=relay  +  x-sessionid / x-sign / x-connid / x-client /
    x-ws-wire-format / x-client-version / x-server-version

用法:
    tools/handshake_probe.py --host 192.168.1.10 --user cmd128 --password '<lab-password>^_^'
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import time
import uuid

# ---------- 极简 WebSocket ----------


class WS:
    def __init__(self, host, port, path, headers, timeout=8.0, verbose=True, tls=False):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            import ssl

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=1")
            except Exception:
                pass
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
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        self.head_raw = head.decode("latin1")
        self.rest = rest
        self.status = self.head_raw.split("\r\n")[0] if self.head_raw else ""
        if verbose:
            print("--- 响应头 ---")
            print(self.head_raw)
            print("-------------")

    def headers(self):
        out = {}
        for line in self.head_raw.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip().lower()] = v.strip()
        return out

    def send_frame(self, payload: bytes, opcode=0x1):
        header = bytearray([0x80 | opcode])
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
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text):
        self.send_frame(text.encode(), 0x1)

    def _read_exact(self, n):
        out = self.rest[:n]
        self.rest = self.rest[n:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise EOFError("connection closed")
            out += chunk
        return out

    def recv_frame(self):
        b0, b1 = self._read_exact(2)
        opcode = b0 & 0x0F
        masked = b1 & 0x80
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self._read_exact(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._read_exact(8))[0]
        mask = self._read_exact(4) if masked else b"\x00\x00\x00\x00"
        data = self._read_exact(n)
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, data

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ---------- 登录 ----------


def login(host, port, user, password, device_name=None):
    did = str(uuid.uuid4())
    ws = WS(host, port, f"/websocket?type=main", {"Cookie": "mode=relay"})
    if "101" not in ws.status:
        print("! 登录 WS 未升级成功:", ws.status)
    req = {
        "req": "user.login",
        "user": user,
        "password": password,
        "stay": True,
        "deviceType": "linux",
        "deviceName": device_name or "handshake-probe",
        "did": did,
    }
    ws.send_text(json.dumps(req, ensure_ascii=False))
    op, data = ws.recv_frame()
    ws.close()
    try:
        obj = json.loads(data.decode("utf-8", "replace"))
    except Exception:
        print("! 登录响应非 JSON:", data[:300])
        return None
    return obj


# ---------- 候选密钥 ----------


def kdf_candidates(secret_b64, uid, token_b64=""):
    """返回 {名字: 32 字节密钥} 的候选集合。"""
    cands = {}

    def add(name, k):
        if isinstance(k, bytes) and len(k) == 32:
            cands.setdefault(name, k)

    raw = b""
    try:
        raw = base64.b64decode(secret_b64)
    except Exception:
        pass
    strs = [secret_b64.encode()]
    if raw:
        strs.append(raw)
    for tag, base in (("s", secret_b64.encode()), ("r", raw)):
        if not base:
            continue
        add(f"{tag}:sha256", hashlib.sha256(base).digest())
        add(f"{tag}:md5x2", hashlib.md5(base).digest() * 2)
        add(f"{tag}:md5+sha", hashlib.sha256(hashlib.md5(base).digest()).digest())
        for extra, en in ((b"", ""), (str(uid).encode(), ":uid"), (b"\x00", ":nul")):
            add(f"{tag}:sha256+{en}", hashlib.sha256(base + extra).digest())
            add(f"{tag}:sha256pre{en}", hashlib.sha256(extra + base).digest())
    if raw and len(raw) == 16:
        add("r:pad", raw + b"\x00" * 16)
        add("r:dup", raw * 2)
    if raw:
        add("r:pad0", (raw + b"\x00" * 32)[:32])
    # HKDF-SHA256
    def hkdf(ikm, salt, info, n=32):
        if not salt:
            salt = b"\x00" * 32
        prk = hashlib.pbkdf2_hmac("sha256", ikm, salt, 1)  # 占位，下面才是真 HKDF
        return None

    def hkdf_sha256(ikm, salt, info, length=32):
        if salt is None:
            salt = b"\x00" * hashlib.sha256().digest_size
        prk = _hmac(salt, ikm)
        t = b""
        okm = b""
        i = 1
        while len(okm) < length:
            t = _hmac(prk, t + info + bytes([i]))
            okm += t
            i += 1
        return okm[:length]

    def _hmac(k, m):
        import hmac as _h

        return _h.new(k, m, hashlib.sha256).digest()

    ikms = []
    if raw:
        ikms.append(("r", raw))
    ikms.append(("s", secret_b64.encode()))
    infos = [b"", b"sign", b"x-sign", b"pubkey", b"pub-key", b"ecdh", b"server-pub",
             b"fn-sync", b"fnsync", b"sync", b"nas", b"secret", b"key"]
    salts = [None, b"", secret_b64.encode(), raw]
    for tag, ikm in ikms:
        for info in infos:
            for si, salt in enumerate(salts):
                if ikm is None:
                    continue
                k = hkdf_sha256(ikm, salt if salt else None, info)
                add(f"{tag}:hkdf[s{si}][{info.decode() or '-'}]", k)
    return cands


def try_decrypt(cands, blob):
    """blob 期望 = nonce(12) + ct + tag(16)。返回 [(名字, 明文)]"""
    hits = []
    if len(blob) < 28:
        return hits
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    layouts = [(blob[:12], blob[12:], "nonce=首12")]
    if len(blob) == 60:
        layouts.append((blob[-12:], blob[:-12], "nonce=末12"))
    for name, K in cands.items():
        for nonce, ct, tag in layouts:
            if len(ct) < 16:
                continue
            try:
                pt = ChaCha20Poly1305(K).decrypt(nonce, ct, None)
                hits.append((name, tag, pt))
            except Exception:
                pass
    return hits


def extract_blobs(frames):
    """从服务端帧里提取候选 60 字节 blob，并原样返回整帧。"""
    out = []
    for op, data in frames:
        if op != 0x2:
            continue
        # protobuf: 12 3e 0a 3c <60 bytes>
        if len(data) >= 64 and data[0] == 0x12 and data[2] == 0x0A:
            ln = data[3]
            out.append(data[4 : 4 + ln])
        out.append(data)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.1.10")
    ap.add_argument("--login-port", type=int, default=5666)
    ap.add_argument("--sync-port", type=int, default=5667)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--seconds", type=float, default=3.0)
    ap.add_argument("--no-login", action="store_true", help="跳过登录，直接用 --secret")
    ap.add_argument("--secret", default="")
    ap.add_argument("--token", default="")
    ap.add_argument("--uid", type=int, default=1000)
    a = ap.parse_args()

    secret, token, uid = a.secret, a.token, a.uid
    if not a.no_login:
        print(f"[1] 登录 {a.host}:{a.login_port} ...")
        obj = login(a.host, a.login_port, a.user, a.password)
        if not obj:
            return 1
        for k in ("result", "uid", "admin", "backId", "machineId"):
            if k in obj:
                print(f"    {k} = {obj[k]}")
        secret = obj.get("secret", "")
        token = obj.get("token", "")
        uid = obj.get("uid", uid)
        print(f"    secret = {secret}")
        print(f"    token  = {token[:24]}...")
    if not secret:
        print("! 没有 secret，无法继续")
        return 1

    print(f"[2] 建立 /sync/event/register ...")
    connid = int.from_bytes(os.urandom(8), "big") & 0x7FFFFFFFFFFFFFFF
    xclient = base64.b64encode(os.urandom(60)).decode()
    headers = {
        "Cookie": "mode=relay",
        "x-sessionid": str(uuid.uuid4()),
        "x-connid": str(connid),
        "x-client": xclient,
        "x-ws-wire-format": "protobuf",
        "x-client-version": "0.20.11",
    }
    ws = WS(a.host, a.sync_port, "/sync/event/register", headers, tls=True)
    print("    connid =", connid)

    frames = []
    deadline = time.time() + a.seconds
    ws.sock.settimeout(1.0)
    while time.time() < deadline:
        try:
            op, data = ws.recv_frame()
        except (socket.timeout, TimeoutError):
            continue
        except Exception as e:
            print("    连接结束:", e)
            break
        frames.append((op, data))
        print(f"    <- op={op:#x} len={len(data)} {data[:80].hex()}")
        if op == 0x8:
            break
    ws.close()

    blobs = extract_blobs(frames)
    print(f"[3] 提取到 {len(blobs)} 个候选 blob: {[len(b) for b in blobs]}")

    cands = kdf_candidates(secret, uid, token)
    print(f"[4] 候选密钥 {len(cands)} 个，开始试解 ...")
    total = 0
    for b in blobs:
        hits = try_decrypt(cands, b)
        for name, tag, pt in hits:
            total += 1
            print(f"*** 命中 {name} [{tag}] blob={b.hex()[:32]}… -> {pt.hex()}")
    if not total:
        print("    未命中。已排除的 KDF 见上（%d 个）。" % len(cands))
    return 0


if __name__ == "__main__":
    sys.exit(main())
