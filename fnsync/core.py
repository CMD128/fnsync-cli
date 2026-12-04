#!/usr/bin/env python3
"""lnx-sync —— 飞牛同步 Linux 独立客户端（自算 x-sign，不依赖 Windows 客户端）

子命令：
  fnsync login                     # 登录并打印 token/uid
  fnsync travel                    # 拉取文件清单（JSON）
  fnsync get <远端路径> [-o 本地]    # 下载一个文件
  fnsync serve [--port 8787]       # 启动本地 Web 界面（与 Win 客户端同款布局）
配置：--config config.json，或直接给 --host/--user/--password/--root
"""
from __future__ import annotations
import argparse, base64, hashlib, hmac, json, os, socket, ssl, struct, sys, time, uuid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# 鉴权常量与 sign 算法集中到 sign.py（唯一来源）
from .sign import SIGN_KEY, SIGN_PREFIX, AEAD_KEY, compute_sign, build_x_sign  # noqa: F401
REQ_TIMEOUT = float(os.environ.get("LNX_TIMEOUT", "6"))  # 单次请求超时（秒）
TRAVEL_BODY = bytes.fromhex("1001") + b"".join(bytes.fromhex("1a03") + s for s in (b"pst", b"~#0", b"lnk", b"swp"))
GENDIFF_BODY = bytes.fromhex("727301360000040000000010")
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE


class TwofaRequired(RuntimeError):
    """登录要求两步验证。

    `secret` 是服务端给的 base32（`isBindTwofaSecret=false` 时表示还没绑定过，
    可以直接用它算码去绑）；`otpauth` 是标准 otpauth:// 串，丢进任何验证器 App 都行。
    """

    def __init__(self, payload: dict):
        self.payload = payload
        self.secret = payload.get("twofaSecret") or ""
        self.otpauth = payload.get("otpauth") or ""
        self.access_token = payload.get("accessToken") or ""
        self.host_name = payload.get("hostName") or ""
        bound = payload.get("isBindTwofaSecret")
        super().__init__(
            f"账号开了两步验证（{'已绑定' if bound else '未绑定'}）。"
            f"secret={self.secret} otpauth={self.otpauth}")


def login(host: str, user: str, password: str, port: int = 5666) -> dict:
    """ws://host:<port>/websocket?type=main -> user.login（默认 5666）"""
    s = socket.create_connection((host, port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET /websocket?type=main HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Upgrade\r\n"
               f"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
               "Cookie: mode=relay\r\n\r\n").encode())
    b = b''
    while b"\r\n\r\n" not in b: b += s.recv(4096)
    _, _, rest = b.partition(b"\r\n\r\n")
    body = json.dumps({"req": "user.login", "user": user, "password": password, "stay": True,
                       "deviceType": "linux", "deviceName": "lnx-sync", "did": str(uuid.uuid4())}).encode()
    mask = os.urandom(4); n = len(body)
    fr = (bytes([0x81, 0x80 | n]) + mask) if n < 126 else (bytes([0x81, 0xFE]) + struct.pack('>H', n) + mask)
    s.sendall(fr + bytes(c ^ mask[i % 4] for i, c in enumerate(body)))
    data = rest
    while len(data) < 2: data += s.recv(4096)
    ln = data[1] & 0x7f; off = 2
    if ln == 126:
        while len(data) < 4: data += s.recv(4096)
        ln = int.from_bytes(data[2:4], 'big'); off = 4
    while len(data) < off + ln: data += s.recv(4096)
    s.close()
    r = json.loads(data[off:off + ln].decode())
    if r.get("isTwofaEnforced") and not r.get("token"):
        raise TwofaRequired(r)
    if r.get('errno'):
        raise RuntimeError(f"登录失败 errno={r.get('errno')} result={r.get('result')}")
    return r


def handshake(host: str, sessionid: str, connid: str, port: int = 5667) -> tuple[bytes, socket.socket]:
    """wss /sync/event/register，自算 x-sign，返回 (会话密钥, 已升级的 socket)"""
    path = "/sync/event/register"
    nonce = int.from_bytes(os.urandom(4), 'big') % 90000000 + 1000000
    ts = int(time.time() * 1000)
    xs = build_x_sign(sessionid, path, nonce, ts)
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    n12 = bytes.fromhex("000000000100000000000000")
    xc = base64.b64encode(n12 + ChaCha20Poly1305(AEAD_KEY).encrypt(n12, pub, None)).decode()
    hdr = [f"GET {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: Upgrade", "Upgrade: websocket",
           "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(),
           "cookie: mode=relay", "x-sessionid: " + sessionid, "x-connid: " + connid, "x-client: " + xc,
           "x-ws-wire-format: protobuf", "x-client-version: 0.20.11", "x-sign: " + xs]
    s = CTX.wrap_socket(socket.create_connection((host, port), timeout=8), server_hostname=host)
    s.sendall(("\r\n".join(hdr) + "\r\n\r\n").encode())
    buf = b''; s.settimeout(6)
    import time as _t
    t0 = _t.time()
    while _t.time() - t0 < 6:
        try: d = s.recv(4096)
        except Exception: break
        if not d: break
        buf += d
        if b'\x12\x3e\x0a\x3c' in buf: break
    j = buf.find(b'\x12\x3e\x0a\x3c')
    if j < 0: raise RuntimeError("握手失败：没收到服务端公钥帧")
    blob = buf[j + 4:j + 64]; sp = None
    for lo, hi in ((0, 12), (12, 24)):
        try: sp = ChaCha20Poly1305(AEAD_KEY).decrypt(blob[lo:hi], blob[:lo] + blob[hi:], None); break
        except Exception: sp = None
    if not sp: raise RuntimeError("服务端公钥解封失败")
    return priv.exchange(X25519PublicKey.from_public_bytes(sp)), s


class Session:
    """已鉴权的数据面会话（每个动作都要自己算 authorization 头）。

    历史名字叫 Data，为兼容 tools/ 里的旧脚本保留 `Data = Session` 别名。
    """
    def __init__(self, host, key, token, connid, root, uid=1000, http_port=443, data_port=5667):
        self.host, self.key, self.token, self.connid, self.root, self.uid = host, key, token, connid, root, uid
        self.trace = 0
        self.http_port = int(http_port or 443)
        self.endpoint = (host, int(data_port or 5667))   # 测试时指向 tcpcut 中继用
        self.last_upload = {}          # 最近一次 upload 的 offset/note，日志与 GUI 用

    def _auth(self, path, nonce, tm):
        plain = struct.pack(">Q", nonce) + bytes(8) + struct.pack(">Q", tm) + base64.b64encode(path.encode())
        n12 = os.urandom(12)
        return base64.b64encode(n12 + ChaCha20Poly1305(self.key).encrypt(n12, plain, None)).decode()

    def call(self, action, method, body, path=None, extra=None,
             ops_hash="13551139706289684069", stream=False):
        import random, urllib.request, urllib.error
        path = path or self.root
        self.trace += 1
        nonce = random.getrandbits(64); tm = int(time.time() * 1000)
        headers = {
            "authorization": "Bearer " + self._auth(path, nonce, tm),
            "x-uid": str(self.uid), "x-connid": str(self.connid),
            "x-watch-root": base64.b64encode(self.root.encode()).decode(),
            "x-file": base64.b64encode(path.encode()).decode(),
            "x-sync-mode": "3", "x-nonce": str(nonce), "x-tm": str(tm),
            "x-magic": str(random.randint(1, 999999)), "x-trace-id": str(self.trace),
            "x-ops-hash": ops_hash, "x-user-token": self.token,
            "x-bodylen": str(len(body)), "accept": "*/*",
        }
        if method == "GET": headers["x-filesize"] = str(len(body))
        if extra: headers.update(extra)
        hostpart = self.host if self.http_port == 443 else f"{self.host}:{self.http_port}"
        req = urllib.request.Request(f"https://{hostpart}/sync/{action}",
                                     data=body if method != "GET" else body or None,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=REQ_TIMEOUT) as r:
                if not stream:
                    return r.status, dict(r.headers), r.read()
                # 分块收：下载限速只有按块配速才平滑（整包 read() 之后限速是没意义的）
                from . import limits
                buf = bytearray()
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    buf += chunk
                    try:
                        limits.throttle("download", len(chunk))
                    except Exception:
                        pass
                return r.status, dict(r.headers), bytes(buf)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def travel(self):
        return self.call("travel", "POST", TRAVEL_BODY,
                         extra={"x-travel-type": "normal", "x-check-acl": "true"})

    def mkdir(self, path):
        """建远端目录：POST /sync/gendir（实测 200，幂等；GET 同样有效）。

        目录不会出现在 travel 清单里（清单只有文件），所以"远端有没有这个目录"
        只能靠本地记账（state 里的 dirs），不能靠清单判断。
        """
        return self.call("gendir", "POST", b"", path=path)

    def gendiff(self, path, stream=True):
        """下载一个文件。stream=True 时按 64 KiB 收并按下载限速配速。"""
        return self.call("gendiff", "POST", GENDIFF_BODY, path=path, stream=stream)

    RESUME_WINDOW = 4096      # 服务端用"已上传前缀的最后 4 KiB 的 md5"做续传校验（实测确认）
    SETTLE_TRIES = 6          # 断开后轮询 GET /sync/upload 的次数（temp 可能还在落盘）
    BACKOFF_BASE = 0.6        # 第 n 轮重试前等 BACKOFF_BASE * 2^(n-1) 秒
    BACKOFF_CAP = 8.0

    def resume_info(self, path):
        """GET /sync/upload -> (offset, diffmd5)。

        实测响应头：`x-offset: <已收字节>`、`x-diffmd5: md5(已收内容的最后 4096 字节)`。
        """
        st, hd, _ = self.call("upload", "GET", b"", path=path)
        if st != 200 or not hd:
            return 0, ""
        off = int((hd.get("x-offset") or hd.get("X-Offset") or 0) or 0)
        md5 = (hd.get("x-diffmd5") or hd.get("X-Diffmd5") or "")
        return off, md5

    def _tail_md5(self, content, offset):
        from .sign import resume_checksum
        return resume_checksum(content, offset, self.RESUME_WINDOW)

    def _resolve_resume(self, path, content):
        """问服务端它收了多少，并判定这次能不能续。

        返回 `(offset, checksum, note)`：
          `note="new"`    服务端没有 temp，整传；
          `note="resume"` offset 与尾巴 md5 都对上，从 offset 续；
          `note="stale"`  对不上（本地文件变了 / temp 不是当前内容的前缀），整传。

        temp 在连接断掉后还可能继续落盘，所以 offset 会抖：轮询到 checksum 命中为止。
        **不接受 rewind**：实测把 x-offset 报得比 temp 小，服务端连响应都不给直接断连
        （sync_server 日志里连 upload::apply 都不出现），所以往下试探只用作诊断。
        """
        from .sign import probe_offsets
        off, srv_md5 = 0, ""
        prev = None
        for i in range(self.SETTLE_TRIES):
            off, srv_md5 = self.resume_info(path)
            if not off:
                return 0, "", "new"
            if off > len(content):
                return 0, "", f"stale:temp 比本地长({off}>{len(content)})"
            # 只认「连续两次 offset 相同」的稳定值：断连后服务端还会把缓冲区落盘，
            # 第一次读到的 offset 可能比真实 temp 小，checksum 也暂时对得上，
            # 直接续会被服务端判 invalid resume（temp 已经往前走了）。
            if off == prev and self._tail_md5(content, off) == srv_md5:
                return off, srv_md5, "resume"
            prev = off
            if i + 1 < self.SETTLE_TRIES:
                time.sleep(0.4 * (i + 1))
        hit = next((k for k, ck in probe_offsets(content, off, self.RESUME_WINDOW)
                    if ck == srv_md5), None)
        why = f"stale:offset={off} 尾巴对不上"
        if hit:
            why += f"（{hit} 处能对上，但服务端不接受 rewind）"
        return 0, "", why

    def upload(self, path, content, fmtime=None, version="0", resume=True,
               max_retries=5, on_progress=None, on_chunk=None, note=None):
        """上传：单次 POST /sync/genapply，body 用 chunked 编码（实测必须）。

        resume=True 时按真协议续传：
          1. GET /sync/upload 拿 `x-offset` 与 `x-diffmd5`（前缀最后 4 KiB 的 md5）；
          2. 本地算出同样的 md5 校验一致后，从 offset 续传，带 `x-checksum` 和 `x-bodylen=剩余长度`；
          3. 发送中断就重新问一次（轮询等 temp 落盘），按指数退避重试，直到成功或轮次用尽；
          4. 尾巴对不上就整传，不在坏 offset 上耗轮次。

        `note`：给了就同步写一份 `last_upload`（并发时每个任务自己一份，避免互相覆盖）；
        `on_chunk(n)`：每发完一块回调一次，用来做逐块限速；
        `on_progress(sent, total, offset)`：sent 是**累计**已发字节（含续传前缀），
        GUI 用它画进度条；offset>0 表示这一轮是续传。
        """
        import random as _r

        def _do(offset: int, body_len: int, checksum: str):
            nonce = _r.getrandbits(64); tm = int(time.time() * 1000)
            plain = struct.pack(">Q", nonce) + bytes(8) + struct.pack(">Q", tm) + base64.b64encode(path.encode())
            n12 = os.urandom(12)
            auth = base64.b64encode(n12 + ChaCha20Poly1305(self.key).encrypt(n12, plain, None)).decode()
            self.trace += 1
            part = content[offset:]
            h = {"authorization": "Bearer " + auth, "x-magic": str(_r.randint(1, 999999)),
                 "x-file": base64.b64encode(path.encode()).decode(), "x-connid": str(self.connid),
                 "x-trace-id": str(self.trace), "x-ops-hash": "13551139706289684069",
                 "x-uid": str(self.uid), "x-watch-root": base64.b64encode(self.root.encode()).decode(),
                 "x-sync-mode": "3", "x-nonce": str(nonce), "x-tm": str(tm),
                 "x-user-token": self.token, "x-bodylen": str(body_len), "accept": "*/*",
                 "host": f"{self.endpoint[0]}:5667", "transfer-encoding": "chunked",
                 "x-version": str(version), "x-offset": str(offset),
                 "x-fmtime": str(fmtime or int(time.time())),
                 "x-file-ct": "0", "x-path-generation": "0", "x-need-rsync": "false"}
            if offset > 0 and checksum:
                h["x-checksum"] = checksum          # 续传必带，服务端要跟 temp 的前缀 md5 比
            req = "POST /sync/genapply HTTP/1.1\r\n" + "\r\n".join(f"{k}: {v}" for k, v in h.items()) + "\r\n\r\n"
            s = CTX.wrap_socket(socket.create_connection(self.endpoint, timeout=REQ_TIMEOUT),
                                server_hostname=self.host)
            sent = 0
            s.sendall(req.encode())
            s.sendall(("%x\r\n" % len(part)).encode())
            try:
                for i in range(0, len(part), 65536):
                    blk = part[i:i + 65536]
                    s.sendall(blk)
                    sent += len(blk)
                    if on_chunk:
                        try:
                            on_chunk(len(blk))
                        except Exception:
                            pass
                    if on_progress:
                        try: on_progress(offset + sent, len(content), offset)
                        except Exception: pass
                s.sendall(b"\r\n0\r\n\r\n")
            except Exception as e:
                try: s.close()
                except Exception: pass
                return {"error": e, "sent": sent, "offset": offset}
            # 读到"头 + Content-Length"就停：连接是 keep-alive，服务端不会关，
            # 傻等 EOF 会白等一整个 REQ_TIMEOUT（实测每次上传多花 6 秒）。
            raw = b""
            while True:
                try:
                    d = s.recv(65536)
                except Exception:
                    break
                if not d:
                    break
                raw += d
                head, sep, rest = raw.partition(b"\r\n\r\n")
                if not sep:
                    continue
                need = 0
                for line in head.split(b"\r\n")[1:]:
                    k, _, v = line.partition(b":")
                    if k.strip().lower() == b"content-length":
                        try:
                            need = int(v.strip())
                        except ValueError:
                            need = 0
                        break
                if len(rest) >= need:
                    break
            s.close()
            head, _, body = raw.partition(b"\r\n\r\n")
            st = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
            return st, head.decode("latin1"), body

        _sink = note          # 别用 note 这个名字：下面 `offset, checksum, note = ...` 会把它覆盖成字符串

        def _set_note(d):
            self.last_upload = dict(d)
            if _sink is not None:
                _sink.clear(); _sink.update(d)

        offset, checksum = 0, ""
        _set_note({"offset": 0, "note": "new", "attempt": 0})
        if resume and len(content) > 0:
            offset, checksum, note = self._resolve_resume(path, content)
            _set_note({"offset": offset, "note": note, "attempt": 0,
                       "resumed": bool(offset)})
        last = None
        for attempt in range(1, max_retries + 1):
            last = _do(offset, len(content) - offset, checksum)
            if isinstance(last, tuple):
                st = last[0]
                if st in (200, 201, 204, 409):
                    self.last_upload.update(offset=offset, attempt=attempt)
                    if _sink is not None:
                        _sink.clear(); _sink.update(self.last_upload)
                    return last
                if offset and st >= 400:            # 服务端不认这次续传 -> 整传
                    offset, checksum = 0, ""
                    self.last_upload.update(note=f"resume 被拒({st})，改整传", offset=0)
                    if _sink is not None:
                        _sink.clear(); _sink.update(self.last_upload)
                    continue
                if st:                              # 整传都被拒：不是续传的问题，交上层
                    self.last_upload.update(offset=offset, attempt=attempt, error=st)
                    return last
            if not resume:
                raise last["error"]
            time.sleep(min(self.BACKOFF_CAP, self.BACKOFF_BASE * (2 ** (attempt - 1))))
            offset, checksum, note = self._resolve_resume(path, content)
            _set_note({"offset": offset, "note": note, "attempt": attempt,
                       "resumed": bool(offset)})
        if isinstance(last, tuple):
            return last
        raise last["error"]


Data = Session          # 兼容旧名


def safe_delete(d, path):
    """删除保护：禁止删除 sync root 本身；路径必须严格位于 root 之下。"""
    import posixpath
    root = posixpath.normpath(d.root)
    tgt = posixpath.normpath(path)
    if tgt == root:
        raise RuntimeError(f"拒绝删除同步根目录本身: {tgt}")
    if not tgt.startswith(root + "/"):
        raise RuntimeError(f"拒绝删除 root 之外的路径: {tgt}")
    st, hd, body = d.call("delete", "POST", b"", path=tgt)
    return st, body


IDENTITY = os.path.join(os.path.expanduser("~/.lnxsync"), "client.json")


def identity() -> dict:
    """本机自己的客户端身份（connid / did），首次用就生成并落盘。

    官方客户端用 connid 标识"一个客户端实例"：两端 connid 撞上会互相 replace 掉
    对方会话（服务端日志 `replace exists connection: …`），之后每个请求都
    `decrypt_http_header_u8: Decryption failed` → HTTP 494。
    实测就是这么踩的：config 里抄了 Windows 客户端的 connid，两边互踢。
    """
    try:
        d = json.load(open(IDENTITY))
        if d.get("connid"):
            return d
    except Exception:
        pass
    import random as _r
    d = {"connid": str(_r.getrandbits(63)), "did": str(uuid.uuid4())}
    try:
        os.makedirs(os.path.dirname(IDENTITY), exist_ok=True)
        with open(IDENTITY, "w") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)
    except Exception:
        pass
    return d


def connect(cfg):
    """登录 + 自算签名握手，返回 (Data, 握手 socket)。

    端口可配（`login_port` / `http_port` / `data_port`），这样同一套代码既能连局域网，
    也能连用户自建的端口映射 / 反向代理（公网场景）。
    """
    if not cfg.get("connid"):
        cfg["connid"] = identity()["connid"]
    if cfg.get("fnid") and not cfg.get("host"):
        from . import fnid as _fnid
        r = _fnid.resolve(cfg["fnid"])
        cfg["host"] = r["host"]
        cfg["resolved_from"] = r["address"]
        # 中继只给一个入口：三个端口都指它，能不能转发由对端 nginx 决定
        for k in ("login_port", "http_port", "data_port"):
            cfg.setdefault(k, r["port"])
            cfg[k] = r["port"]
    login_port = int(cfg.get("login_port") or 5666)
    http_port = int(cfg.get("http_port") or 443)
    data_port = int(cfg.get("data_port") or 5667)
    tok = login(cfg["host"], cfg["user"], cfg["password"], login_port)
    sid = str(uuid.uuid4())
    key, ws = handshake(cfg["host"], sid, cfg["connid"], data_port)
    return Session(cfg["host"], key, tok.get("token", ""), cfg["connid"],
                   cfg.get("root", "/vol1/1000/SyncLab"), tok.get("uid", 1000),
                   http_port=http_port, data_port=data_port), ws


def load_cfg(a):
    """配置来源优先级：命令行 > config.json > 设置里保存的连接（GUI 编辑过的）。"""
    cfg = {}
    if a.config and os.path.exists(a.config):
        cfg = json.load(open(a.config))
    if not cfg.get("host"):
        try:
            from . import tasks
            conn = (tasks.load_settings() or {}).get("connection") or {}
            for k in ("host", "login_port", "http_port", "data_port", "nas_name",
                      "user", "root", "fnid", "events"):
                if conn.get(k):
                    cfg[k] = conn[k]
        except Exception:
            pass
    for k in ("host", "user", "password", "root", "connid",
              "login_port", "http_port", "data_port", "fnid", "events"):
        v = getattr(a, k, None)
        if v: cfg[k] = v
    cfg.setdefault("root", "/vol1/1000/SyncLab")
    return cfg


def main():
    ap = argparse.ArgumentParser(prog="fnsync")
    ap.add_argument("cmd", choices=["login", "travel", "get", "serve", "discover", "resolve", "demo"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("-o", "--out")
    ap.add_argument("--config")
    ap.add_argument("--host", default=os.environ.get("FNS_HOST"))
    ap.add_argument("--user", default=os.environ.get("FNS_USER"))
    ap.add_argument("--password", default=os.environ.get("FNS_PASS"))
    ap.add_argument("--root", default=os.environ.get("FNS_ROOT"))
    ap.add_argument("--connid", default=os.environ.get("FNS_CONNID"))
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--no-tray", action="store_true", help="serve 时不启动托盘图标")
    ap.add_argument("--allow-multi", action="store_true", help="跳过单实例锁（多开会互相踢会话）")
    ap.add_argument("--login-port", type=int, help="登录 WebSocket 端口（默认 5666）")
    ap.add_argument("--http-port", type=int, help="数据面 HTTPS 端口（默认 443）")
    ap.add_argument("--data-port", type=int, help="上传/事件端口（默认 5667）")
    ap.add_argument("--fnid", help="飞牛公网标识；给了就用中继地址，不用 --host")
    a = ap.parse_args()
    if a.cmd == "discover":                       # 扫描局域网，不需要 host/user
        from . import discovery
        return discovery.main(["--timeout", "3"])
    if a.cmd == "demo":                           # 完全离线的自检演示
        from . import demo
        return demo.main()
    if a.cmd == "resolve":                        # 只解析 FN ID
        from . import fnid as _fnid
        if not a.arg:
            ap.error("resolve 需要一个 FN ID")
        return _fnid.main([a.arg])
    cfg = load_cfg(a)
    if not cfg.get("host") or not cfg.get("user"): ap.error("缺少 --host/--user/--password")
    if a.cmd == "login":
        print(json.dumps(login(cfg["host"], cfg["user"], cfg["password"]), ensure_ascii=False)); return 0
    if a.cmd == "serve":
        from . import lockfile
        from .webui import serve
        lock = None
        if not getattr(a, "allow_multi", False):
            lock = lockfile.acquire()
            if lock is None:
                print(f"已有实例在运行（pid {lockfile.holder() or '?'}）；"
                      f"要强行再起一个加 --allow-multi", flush=True)
                return 1
        try:
            serve(cfg, a.port, with_tray=not a.no_tray)
        finally:
            if lock:
                lock.close()
        return 0
    d, ws = connect(cfg)
    try:
        if a.cmd == "travel":
            st, hd, body = d.travel()
            out = a.out or "manifest.bin"
            open(out, "wb").write(body)
            print(json.dumps({"status": st, "len": len(body), "out": out}, ensure_ascii=False))
        elif a.cmd == "get":
            st, hd, body = d.gendiff(a.arg)
            out = a.out or os.path.basename(a.arg)
            open(out, "wb").write(body)
            print(json.dumps({"status": st, "len": len(body), "out": out}, ensure_ascii=False))
    finally:
        try: ws.close()
        except Exception: pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
