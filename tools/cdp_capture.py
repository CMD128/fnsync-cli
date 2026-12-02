#!/usr/bin/env python3
"""用 CDP 驱动一个无头 Chrome，把 fnOS 的页面跑起来，抓它自己发出的 /sync/* 请求头。

为什么需要它：`/sync/*` 的业务请求要带 `x-tm`/`x-nonce`/`x-sign` 等一堆头，
靠猜格式效率太低；让浏览器里的官方前端自己去发，我们只做旁观者，一次就能拿到真值。

步骤：
  1) 启动 headless chrome（独立 profile，不碰用户浏览器）
  2) Network.enable + 注入 `fnos-token` cookie（token 由 tools/ws_probe.py 的 user.login 得到）
  3) 打开目标页面（默认 /fn-sync/），把含 /sync/ 的请求连同**完整请求头**打成 JSON

用法:
  tools/cdp_capture.py --token '<token>' [--url https://192.168.1.10:5667/fn-sync/] [--seconds 25]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.request

PORT = 9222


class WS:
    def __init__(self, url: str, timeout: float = 10.0):
        assert url.startswith("ws://")
        hostport, _, path = url[5:].partition("/")
        host, _, port = hostport.partition(":")
        self.sock = socket.create_connection((host, int(port or 80)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: Upgrade\r\n"
               f"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n")
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.sock.recv(4096)
        self.rest = buf.split(b"\r\n\r\n", 1)[1]

    def send(self, obj: dict) -> None:
        payload = json.dumps(obj).encode()
        mask = os.urandom(4)
        head = bytearray([0x81])
        n = len(payload)
        if n < 126:
            head.append(0x80 | n)
        elif n < 65536:
            head.append(0x80 | 126); head += struct.pack(">H", n)
        else:
            head.append(0x80 | 127); head += struct.pack(">Q", n)
        head += mask
        self.sock.sendall(bytes(head) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _read(self, n: int) -> bytes:
        out = self.rest[:n]; self.rest = self.rest[n:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("closed")
            out += chunk
        return out

    def recv(self):
        b0, b1 = self._read(2)
        ln = b1 & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", self._read(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", self._read(8))[0]
        data = self._read(ln) if ln else b""
        return json.loads(data.decode("utf-8", "replace"))


def launch(profile: str) -> subprocess.Popen:
    for exe in ("google-chrome", "microsoft-edge"):
        try:
            return subprocess.Popen(
                [exe, "--headless=new", f"--remote-debugging-port={PORT}",
                 f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
                 "--ignore-certificate-errors", "--disable-gpu", "about:blank"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            continue
    raise SystemExit("no chromium-based browser found")


def ws_url() -> str:
    for _ in range(30):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=2) as r:
                for t in json.load(r):
                    if t.get("type") == "page":
                        return t["webSocketDebuggerUrl"]
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.4)
    raise SystemExit("devtools endpoint not ready")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", required=True)
    ap.add_argument("--host", default="192.168.1.10")
    ap.add_argument("--url", default=None)
    ap.add_argument("--seconds", type=float, default=25.0)
    ap.add_argument("--out", default="lab/cdp-sync-headers.json")
    a = ap.parse_args()
    url = a.url or f"https://{a.host}:5667/fn-sync/"

    proc = launch("/tmp/cdp-fnsync-profile")
    try:
        ws = WS(ws_url())
        mid = 0

        def call(method, params=None):
            nonlocal mid
            mid += 1
            ws.send({"id": mid, "method": method, "params": params or {}})
            return mid

        call("Network.enable")
        call("Page.enable")
        call("Network.setCookie", {"name": "fnos-token", "value": a.token, "domain": a.host,
                                   "path": "/", "secure": True, "httpOnly": False})
        call("Network.setCookie", {"name": "fnos-token", "value": a.token, "domain": a.host,
                                   "path": "/"})
        call("Page.navigate", {"url": url})

        deadline = time.time() + a.seconds
        hits = []
        ws.sock.settimeout(1.0)
        while time.time() < deadline:
            try:
                msg = ws.recv()
            except (socket.timeout, ConnectionError):
                continue
            if msg.get("method") != "Network.requestWillBeSent":
                continue
            p = msg.get("params", {})
            u = p.get("request", {}).get("url", "")
            if "/sync/" in u:
                hits.append({"url": u, "method": p["request"].get("method"),
                             "headers": p["request"].get("headers")})
                print(f"[hit] {p['request'].get('method')} {u}")
                for k, v in (p["request"].get("headers") or {}).items():
                    print(f"        {k}: {v}")

        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(hits, fh, ensure_ascii=False, indent=1)
        print(f"\n共 {len(hits)} 个 /sync/ 请求，已写入 {a.out}")
        return 0 if hits else 1
    finally:
        proc.terminate()


if __name__ == "__main__":
    sys.exit(main())
