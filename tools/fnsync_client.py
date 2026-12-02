#!/usr/bin/env python3
"""飞牛同步 /sync 数据面客户端（Linux，实验机验证版）。

已验证可用（2026-11-27，sync_server 0.20.12）：
  * travel   —— 拉取文件清单（protobuf，响应用同一把会话密钥加密）
  * gendiff  —— 下载文件内容（409 + x-result: nodiff 时 body 就是整文件）

未完成：
  * upload + genapply —— upload 返回 200，但 genapply 需要正确的版本/内容校验字段，暂未打通

鉴权模型（实测，见 docs/96、docs/95 §19）：
  authorization: Bearer base64( nonce[12] ‖ ChaCha20-Poly1305(K, nonce, plaintext) )
  plaintext = u64be(x-nonce) ‖ 8×00 ‖ u64be(x-tm) ‖ base64(路径)
  K = 会话密钥（32B）。注意：K 是 ECDH 派生的**每会话密钥**，脚本通过环境变量注入；
      实验机上可用 tools/ 里的内存取证脚本从服务端/客户端进程取出。

用法：
  K=<64 hex> python3 tools/fnsync_client.py --token <x-user-token> --connid <cid> travel
  K=... python3 tools/fnsync_client.py --token ... --connid ... get /vol1/1000/SyncLab/fromnas.txt out.bin
"""

from __future__ import annotations

import argparse
import base64
import os
import random
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# travel 的过滤器规则（protobuf：field2=1，field3=四个后缀）
TRAVEL_BODY = bytes.fromhex("1001") + b"".join(bytes.fromhex("1a03") + s for s in (b"pst", b"~#0", b"lnk", b"swp"))
# gendiff 的探测体（12 B，实测原样）
GENDIFF_BODY = bytes.fromhex("727301360000040000000010")


class SyncClient:
    def __init__(self, host: str, key: bytes, token: str, connid: int, root: str, uid: int = 1000):
        self.host = host
        self.key = key
        self.token = token
        self.connid = connid
        self.root = root
        self.uid = uid
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        self.trace = 0

    # --- 鉴权头 ---
    def _auth(self, path: str, nonce: int, tm: int) -> str:
        plain = struct.pack(">Q", nonce) + bytes(8) + struct.pack(">Q", tm) + base64.b64encode(path.encode())
        n12 = os.urandom(12)
        return base64.b64encode(n12 + ChaCha20Poly1305(self.key).encrypt(n12, plain, None)).decode()

    def call(self, action: str, method: str, body: bytes, path: str | None = None,
             extra: dict[str, str] | None = None, ops_hash: str = "13551139706289684069"):
        path = path or self.root
        self.trace += 1
        nonce = random.getrandbits(64)
        tm = int(time.time() * 1000)
        headers = {
            "authorization": "Bearer " + self._auth(path, nonce, tm),
            "x-uid": str(self.uid),
            "x-connid": str(self.connid),
            "x-watch-root": base64.b64encode(self.root.encode()).decode(),
            "x-file": base64.b64encode(path.encode()).decode(),
            "x-sync-mode": "3",
            "x-nonce": str(nonce),
            "x-tm": str(tm),
            "x-magic": str(random.randint(1, 999999)),
            "x-trace-id": str(self.trace),
            "x-ops-hash": ops_hash,
            "x-user-token": self.token,
            "x-bodylen": str(len(body)),
            "accept": "*/*",
        }
        if method == "GET":
            headers["x-filesize"] = str(len(body))
        if extra:
            headers.update(extra)
        req = urllib.request.Request(f"https://{self.host}/sync/{action}",
                                     data=body if method != "GET" else body or None,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    # --- 动作 ---
    def travel(self):
        st, hd, body = self.call("travel", "POST", TRAVEL_BODY,
                                 extra={"x-travel-type": "normal", "x-check-acl": "true"})
        if st != 200:
            return st, None, body
        # 响应同样以 nonce[12] ‖ 密文 封装
        plain = ChaCha20Poly1305(self.key).decrypt(body[:12], body[12:], None)
        return st, plain, body


    def put(self, path: str, content: bytes):
        """上传：upload(GET, body=内容) → gensign(md5+长度) → genapply(body=内容, need_rsync=false)"""
        import hashlib
        st, hd, _ = self.call("upload", "GET", content, path=path, extra={"x-filesize": str(len(content))})
        if st != 200:
            return st, hd, b"upload failed"
        hh = {k.lower(): v for k, v in hd.items()}
        md5hex = hh.get("x-diffmd5") or hashlib.md5(content).hexdigest()
        sign_body = bytes.fromhex("727301360000040000000010") + bytes.fromhex(md5hex) + struct.pack("<I", len(content))
        self.call("gensign", "POST", sign_body, path=path,
                  extra={"x-bodylen": str(len(sign_body)), "x-fmtime": str(int(time.time())),
                         "x-version": "0", "x-sync-base-version": "0"})
        extra = {"x-version": "0", "x-sync-base-version": "0", "x-offset": "0",
                 "x-bodylen": str(len(content)), "x-fmtime": str(int(time.time())),
                 "x-file-ct": "0", "x-path-generation": hh.get("x-path-generation", "0"),
                 "x-need-rsync": "false"}
        return self.call("genapply", "POST", content, path=path, extra=extra)

    def gendiff(self, path: str, need_rsync: bool = False):
        st, hd, body = self.call("gendiff", "POST", GENDIFF_BODY, path=path,
                                 extra={"x-need-rsync": "true" if need_rsync else "false"})
        return st, hd, body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.1.10:5667")
    ap.add_argument("--token", required=True)
    ap.add_argument("--connid", required=True, type=int)
    ap.add_argument("--root", default="/vol1/1000/SyncLab")
    ap.add_argument("--uid", default=1000, type=int)
    ap.add_argument("cmd", choices=["travel", "get", "put"])
    ap.add_argument("path", nargs="?")
    ap.add_argument("out", nargs="?")
    a = ap.parse_args()

    if len(os.environ.get("K", "")) != 64:
        print("需要环境变量 K=<64 hex 会话密钥>", file=sys.stderr)
        return 2
    c = SyncClient(a.host, bytes.fromhex(os.environ["K"]), a.token, a.connid, a.root, a.uid)

    if a.cmd == "travel":
        st, plain, raw = c.travel()
        print("status", st, "raw_len", len(raw))
        if plain:
            print("manifest_len", len(plain))
            print(plain.hex())
        return 0 if st == 200 else 1

    if a.cmd == "put":
        data = open(a.path, "rb").read()
        st, hd, body = c.put(a.out or a.path.replace("\\", "/"), data)
        print("status", st, "resp", body[:100])
        return 0 if st == 200 else 1

    st, hd, body = c.gendiff(a.path)
    hh = {k.lower(): v for k, v in hd.items()}
    print("status", st, "x-result", hh.get("x-result"), "len", len(body))
    if st in (200, 409) and body:
        out = a.out or os.path.basename(a.path)
        with open(out, "wb") as f:
            f.write(body)
        print("saved", out, len(body), "bytes")
    return 0 if st in (200, 409) else 1


if __name__ == "__main__":
    sys.exit(main())
