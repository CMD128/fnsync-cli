#!/usr/bin/env python3
"""飞牛同步 /sync 协议探针 —— 手搓 WebSocket（RFC6455）客户端，不需要第三方库。

用途：直接对 fnOS 的 `/sync/event/register` 发起 ws 握手，打印服务端返回头与推送帧，
再按需发送文本帧，观察服务端的报错（`sync_server` 的报错非常详细，足以反推协议）。

用法:
    tools/ws_probe.py --host 192.168.1.10 --port 5666 --uid 1000 --seconds 5
    tools/ws_probe.py … --send '{"action":"travel"}'      # 发送一帧文本
    tools/ws_probe.py … --header 'x-client: 0.2.3'        # 追加任意头
"""

from __future__ import annotations

import argparse
import base64
import os
import socket
import struct
import sys
import time


class WS:
    def __init__(self, host: str, port: int, path: str, headers: dict[str, str], timeout: float = 8.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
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

    def headers(self) -> dict[str, str]:
        out = {}
        for line in self.head_raw.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip().lower()] = v.strip()
        return out

    # ---- 帧编解码 ----
    def send_text(self, text: str) -> None:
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
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _read_exact(self, n: int) -> bytes:
        out = self.rest[:n]
        self.rest = self.rest[n:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("peer closed")
            out += chunk
        return out

    def recv_frame(self) -> tuple[int, bytes]:
        b0, b1 = self._read_exact(2)
        opcode = b0 & 0x0F
        masked = b1 & 0x80
        ln = b1 & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", self._read_exact(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", self._read_exact(8))[0]
        mask = self._read_exact(4) if masked else None
        data = self._read_exact(ln) if ln else b""
        if mask:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, data

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.1.10")
    ap.add_argument("--port", type=int, default=5666)
    ap.add_argument("--path", default="/sync/event/register")
    ap.add_argument("--uid", default="1000")
    ap.add_argument("--client", default="0.2.3")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--send", default=None)
    ap.add_argument("--seconds", type=float, default=5.0)
    a = ap.parse_args()

    headers = {"x-uid": a.uid, "x-client": a.client}
    for h in a.header:
        k, _, v = h.partition(":")
        headers[k.strip()] = v.strip()

    ws = WS(a.host, a.port, a.path, headers)
    print("== 状态行 ==", ws.status)
    for k, v in ws.headers().items():
        print(f"   {k}: {v}")
    if "101" not in ws.status:
        print("!! 不是 101，退化为普通 HTTP 响应")
        return 1

    if a.send:
        print(f"\n== 发送 ==\n{a.send}")
        ws.send_text(a.send)

    deadline = time.time() + a.seconds
    ws.sock.settimeout(1.0)
    n = 0
    while time.time() < deadline:
        try:
            opcode, data = ws.recv_frame()
        except socket.timeout:
            continue
        except ConnectionError as exc:
            print("连接关闭:", exc)
            break
        n += 1
        kind = {1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}.get(opcode, str(opcode))
        preview = data[:400]
        try:
            txt = preview.decode("utf-8")
        except UnicodeDecodeError:
            txt = preview.hex()
        print(f"\n== 帧#{n} {kind} len={len(data)} ==\n{txt}")
    print(f"\n共收到 {n} 帧")
    ws.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
