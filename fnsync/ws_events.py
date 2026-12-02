#!/usr/bin/env python3
"""ws_events.py —— 飞牛同步「事件通道」独立实现（自研客户端用）

协议来源：docs/97-握手与x-sign.md §111（中间人抓真客户端帧 + 解密验证）

链路
    wss://NAS:5667/sync/event/register
    x-client  = 12B 零 nonce ‖ AEAD(AEAD_KEY, 自己的 X25519 公钥) ‖ tag      (60B)
    x-sign    = 12B random  ‖ AEAD(AEAD_KEY, "nonce=..&timestamp=..&sign=..")
    服务端首帧 = 12 3e 0a 3c ‖ (12B 零 nonce ‖ AEAD(AEAD_KEY, 服务端公钥) ‖ tag)
    会话密钥 K = X25519(自己私钥, 服务端公钥) 原始共享秘密（不套 HKDF）

数据帧（双向）
    payload = nonce12 ‖ AEAD(K, protobuf)
    nonce12 = 4 个 0 ‖ u32 LE(序号，从 0 起) ‖ 4 个 0

protobuf 消息（已实测字段号）
    WsAction
        3: HandShakeReq{}          客户端→服务端，首帧固定 1a 00
        4: HandShakeResp{1: nasid}  服务端→客户端（nasid = 登录返回的 machineId）
        5: HandShakePerm{}         客户端→服务端，2a 00
        6: CtlAction               客户端→服务端（以及服务端回执）
        7: NasEvent{events: [...]} 服务端→客户端（文件事件）
    CtlAction
        1: req_id (u64)
        2: CtlRefreshToken / CtlCustomMsg（实测：{1: 44 字符 base64 token}，服务器回 3:{1:1}=succ）
        3: 成功回执 {1: 1}
        4: AddWatch（客户端请求）
        5: 错误 {1: "错误文本"}（服务端回执）
    AddWatch
        1: ops_hash (u64)   2: path (string)   3: filter_rule
        4: uid (u32)        5: sync_direction (enum 3 = Both)
    FilterRule
        1: only_dir(bool) 2: ignore_dotfiles(bool) 3: ignore_extensions(repeated string)
        4: size_lower_bound 5: size_upper_bound
    PbFileEvent（NasEvent.events 的元素）
        Create{ is_dir, fmtime, file_size } / Modify{...} / Remove{...} / Rename{src_path, dst_path}

token（已结案）
    服务端安装 watch 需要 32 字节 trim token，位置是 AddWatch 的 **field 6**
    （登录返回的 token，44 字符 base64）。补上后服务端日志变为：
        INFO wsloop: add watch: <path>, reqid: 1 ... / create new subscriber / add watch send resp
    详见 docs/97 §111.5。

用法
    python3 ws_events.py --config cfg.json --root /vol1/1000/SyncLab --raw
"""
from __future__ import annotations

import argparse, base64, hashlib, hmac, json, os, random, socket, ssl, struct, sys, time, uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .sign import (AEAD_KEY, SIGN_KEY, SIGN_PREFIX, build_x_sign,
                  seal_pubkey, unseal_pubkey)

WS_PATH = "/sync/event/register"
DEFAULT_OPS_HASH = 13551139706289684069
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


# --------------------------------------------------------------- protobuf
def varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def f_varint(fn: int, v: int) -> bytes:
    return varint(fn << 3) + varint(v)


def f_bytes(fn: int, b) -> bytes:
    if isinstance(b, str):
        b = b.encode()
    return varint(fn << 3 | 2) + varint(len(b)) + b


def pb_decode(buf: bytes) -> dict:
    """宽松解码：返回 {字段号: 值或列表}，嵌套能解则解成 dict。"""
    out: dict = {}
    i, n = 0, len(buf)
    while i < n:
        try:
            sh = 0
            key = 0
            while True:
                c = buf[i]; i += 1
                key |= (c & 0x7F) << sh
                if not c & 0x80:
                    break
                sh += 7
            fn, wt = key >> 3, key & 7
            if wt == 0:
                v = 0; sh = 0
                while True:
                    c = buf[i]; i += 1
                    v |= (c & 0x7F) << sh
                    if not c & 0x80:
                        break
                    sh += 7
            elif wt == 2:
                ln = 0; sh = 0
                while True:
                    c = buf[i]; i += 1
                    ln |= (c & 0x7F) << sh
                    if not c & 0x80:
                        break
                    sh += 7
                v = buf[i:i + ln]; i += ln
            elif wt == 5:
                v = int.from_bytes(buf[i:i + 4], "little"); i += 4
            elif wt == 1:
                v = int.from_bytes(buf[i:i + 8], "little"); i += 8
            else:
                break
        except IndexError:
            break
        if wt == 2 and v:
            sub = None
            try:
                sub = pb_decode(v)
            except Exception:
                sub = None
            text = None
            try:
                s = v.decode()
                if all(32 <= ord(c) < 127 for c in s):
                    text = s
            except Exception:
                pass
            val = text if text is not None else v
            # 嵌套结构同时保留（供上层按需取）
            if text is None and sub:
                val = sub
        else:
            val = v
        if fn in out:
            if not isinstance(out[fn], list):
                out[fn] = [out[fn]]
            out[fn].append(val)
        else:
            out[fn] = val
    return out


# ------------------------------------------------------------ crypto bits
seal_pub = seal_pubkey        # 兼容旧名，实现见 sign.py
unseal_pub = unseal_pubkey


# --------------------------------------------------------------- websocket
class ConnectionClosed(RuntimeError):
    """服务端 close 帧 / TCP 断开——调用方应重连。"""


def _ws_send(sock, payload: bytes, op: int = 2):
    n = len(payload)
    mask = os.urandom(4)
    if n < 126:
        hdr = bytes([0x80 | op, 0x80 | n])
    elif n < 65536:
        hdr = bytes([0x80 | op, 0x80 | 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([0x80 | op, 0x80 | 127]) + struct.pack(">Q", n)
    sock.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(payload)))


class _FrameBuf:
    """有状态帧缓冲。

    关键点：残余字节挂在实例上，**超时只返回、不丢半帧**。
    （旧实现把 buf 放在生成器局部，`watch_events` 每 0.5s 重入一次就会把
      跨窗口的半帧丢掉，导致字节流失步、之后所有帧解密失败。）
    """

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def frames(self, timeout=30.0):
        self.sock.settimeout(timeout)
        deadline = time.time() + timeout
        while True:
            while True:                       # 先吐出缓冲里的完整帧
                f = self._pop()
                if f is None:
                    break
                yield f
            if time.time() >= deadline:
                return                        # ← self.buf 原样保留
            try:
                d = self.sock.recv(65536)
            except socket.timeout:
                return                        # ← 同样保留
            if not d:
                raise ConnectionClosed("服务端关闭了 TCP 连接")
            self.buf += d

    def _pop(self):
        buf = self.buf
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        op, ln, off = b0 & 0x0F, b1 & 0x7F, 2
        if ln == 126:
            if len(buf) < 4:
                return None
            ln = struct.unpack(">H", buf[2:4])[0]; off = 4
        elif ln == 127:
            if len(buf) < 10:
                return None
            ln = struct.unpack(">Q", buf[2:10])[0]; off = 10
        if len(buf) < off + ln:
            return None
        pl = buf[off:off + ln]
        self.buf = buf[off + ln:]
        return op, pl


class EventClient:
    """事件通道：握手 → AddWatch → 收 NasEvent"""

    def __init__(self, host: str, root: str, uid: int = 1000, connid: str | None = None,
                 ops_hash: int = DEFAULT_OPS_HASH, token: str = "", log=print):
        self.host, self.root, self.uid = host, root, uid
        self.token = token or ""       # 登录返回的 32B token（base64 44 字符），watch 必须带上
        self.connid = connid or str(random.getrandbits(62))
        self.ops_hash = ops_hash
        self.log = log
        self.sock = None
        self.key = None
        self.seq = 0
        self.req_id = 0
        self._rf = None            # _FrameBuf，重连时重建

    # ---- 连接 + 握手
    def connect(self, sessionid: str):
        nonce = random.getrandbits(32) % 900000 + 100000
        ts = int(time.time() * 1000)
        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        hdr = [
            f"GET {WS_PATH} HTTP/1.1", f"Host: {self.host}:5667",
            "Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(),
            "cookie: mode=relay", "x-sessionid: " + sessionid, "x-connid: " + self.connid,
            "x-client: " + base64.b64encode(seal_pub(pub)).decode(),
            "x-ws-wire-format: protobuf", "x-client-version: 0.20.11",
            "x-sign: " + build_x_sign(sessionid, WS_PATH, nonce, ts),
        ]
        self.sock = CTX.wrap_socket(socket.create_connection((self.host, 5667), timeout=8),
                                    server_hostname=self.host)
        self.sock.sendall(("\r\n".join(hdr) + "\r\n\r\n").encode())
        buf, t0 = b"", time.time()
        self.sock.settimeout(6)
        while time.time() - t0 < 6 and b"\x12\x3e\x0a\x3c" not in buf:
            d = self.sock.recv(65536)
            if not d:
                break
            buf += d
        j = buf.find(b"\x12\x3e\x0a\x3c")
        if j < 0:
            raise RuntimeError("握手失败：没有收到服务端公钥帧")
        sp = unseal_pub(buf[j + 4:j + 64])
        if not sp:
            raise RuntimeError("服务端公钥解封失败")
        self.key = priv.exchange(X25519PublicKey.from_public_bytes(sp))
        # HandShakeReq + HandShakePerm（官方客户端的固定开场）
        self.send(b"\x1a\x00")
        self.send(b"\x2a\x00")
        return self

    # ---- 帧
    def send(self, plaintext: bytes):
        n12 = bytes(4) + struct.pack("<I", self.seq) + bytes(4)
        self.seq += 1
        _ws_send(self.sock, n12 + ChaCha20Poly1305(self.key).encrypt(n12, plaintext, None))

    def recv_loop(self, timeout: float = 30.0):
        """产出 (opcode, 明文)。

        - 超时只返回、半帧保留在 self._rf 里；
        - WS ping 自动回 pong；收到 close 抛 ConnectionClosed（调用方负责重连）；
        - protobuf 层 Ping(`42 00`) 自动回 Pong(`4a 00`)；
        - 解不开的帧跳过并打日志，绝不把密文当明文交出去。
        """
        if self._rf is None:
            self._rf = _FrameBuf(self.sock)
        for op, pl in self._rf.frames(timeout):
            if op == 9:                              # WS ping
                _ws_send(self.sock, pl, op=10)
                continue
            if op == 10:                             # WS pong
                continue
            if op == 8:
                raise ConnectionClosed("收到 WS close 帧")
            if op not in (1, 2):
                continue
            pt = None
            for n12, body in ((pl[:12], pl[12:]), (bytes(12), pl)):
                try:
                    pt = ChaCha20Poly1305(self.key).decrypt(n12, body, None)
                    break
                except Exception:
                    continue
            if pt is None:
                self.log(f"[ws] 无法解密的帧（{len(pl)}B），已跳过")
                continue
            self.last_plain = pt
            if len(pt) == 2 and pt[0] == 0x42:       # protobuf Ping
                self.send(b"\x4a\x00")               # protobuf Pong
                continue
            yield op, pt

    # ---- 业务
    def add_watch(self, filter_rule: dict | None = None, direction: int = 3):
        self.req_id += 1
        fr = b""
        if (filter_rule or {}).get("ignore_dotfiles"):
            fr += f_varint(2, 1)
        for ext in (filter_rule or {}).get("ignore_extensions", []) or []:
            fr += f_bytes(3, ext)
        add = (f_varint(1, self.ops_hash) + f_bytes(2, self.root) + f_bytes(3, fr) +
               f_varint(4, self.uid) + f_varint(5, direction))
        if self.token:
            add += f_bytes(6, self.token)   # ← 官方客户端同款：AddWatch field6 = 44 字符 token
        self.send(f_bytes(6, f_varint(1, self.req_id) + f_bytes(4, add)))
        return self.req_id

    @staticmethod
    def parse_event(pt: bytes) -> dict:
        """把一帧明文解析成 {'kind': 'NasEvent'|'CtlAction'|'HandShakeResp'|...}

        NasEvent:  1: ops_hash, 2: PbFileEvent(repeated)
        PbFileEvent: 1: Create{1:is_dir,2:path,3:fmtime,4:file_size}
                     2: Modify{...} 3: Remove{2:path} 4: Rename{src_path,dst_path}
        """
        msg = pb_decode(pt)
        if 7 in msg:
            node = msg[7]
            ops_hash, events = None, []
            if isinstance(node, dict):
                ops_hash = node.get(1)
                raw = node.get(2, [])
                for item in (raw if isinstance(raw, list) else [raw]):
                    if isinstance(item, dict):
                        events.append(EventClient.parse_fileevent(item))
                    elif isinstance(item, (bytes, bytearray)):
                        events.append(EventClient.parse_fileevent(pb_decode(item)))
            return {"kind": "NasEvent", "ops_hash": ops_hash, "events": events}
        if 6 in msg:
            ctl = msg[6]
            out = {"kind": "CtlAction"}
            if isinstance(ctl, dict):
                out["req_id"] = ctl.get(1)
                if 5 in ctl:
                    resp = ctl[5]
                    if isinstance(resp, dict) and 1 in resp:
                        out["error"] = resp.get(1)
                    else:
                        out["add_watch_resp"] = "ok"
                if 4 in ctl:
                    out["add_watch_resp"] = out.get("add_watch_resp", "ok")
            return out
        if 4 in msg:
            node = msg[4]
            nasid = None
            if isinstance(node, dict):
                nasid = node.get(1)
            return {"kind": "HandShakeResp", "nasid": nasid}
        if 8 in msg:
            return {"kind": "Ping"}
        if 10 in msg:
            return {"kind": "Close"}
        return {"kind": "unknown", "raw": pt.hex()}

    # 实测字段号（2026-12-01 VM106，逐帧明文 hex 见 docs/97 §111.9）
    #   Create {1:is_dir, 2:path, 3:fmtime, 4:file_size}
    #   Modify {1:path,   2:fmtime, 3:file_size, 4:allow_change_action}
    #   Remove {1:path}
    #   Rename {1:src_path, 2:dst_path, 3:fmtime}
    EVENT_KINDS = {1: "create", 2: "modify", 3: "remove", 4: "rename"}
    EVENT_LAYOUT = {
        "create": {"path": 2, "is_dir": 1, "fmtime": 3, "size": 4},
        "modify": {"path": 1, "fmtime": 2, "size": 3, "allow_change_action": 4},
        "remove": {"path": 1},
        "rename": {"src": 1, "dst": 2, "fmtime": 3},
    }

    @staticmethod
    def parse_fileevent(node: dict) -> dict:
        """PbFileEvent -> {kind, path, ...}（字段号全部实测，不猜）"""
        if not isinstance(node, dict):
            return {"raw": node}
        for fn, name in EventClient.EVENT_KINDS.items():
            if fn not in node:
                continue
            body = node[fn]
            ev = {"kind": name}
            if isinstance(body, dict):
                lay = EventClient.EVENT_LAYOUT[name]
                if name == "rename":
                    ev["path"] = body.get(lay["src"])
                    ev["dst_path"] = body.get(lay["dst"])
                    ev["fmtime"] = body.get(lay["fmtime"])
                else:
                    for key, num in lay.items():
                        if key == "path":
                            ev["path"] = body.get(num)
                        elif key == "is_dir":
                            ev["is_dir"] = bool(body.get(num))
                        else:
                            ev[key] = body.get(num)
            elif isinstance(body, (bytes, bytearray)) and body:
                ev.update(EventClient.parse_fileevent(pb_decode(body)))
            return ev
        return {"raw": node}

    def watch(self, filter_rule=None, direction=3, idle=60.0, on_event=None):
        rid = self.add_watch(filter_rule, direction)
        self.log(f"[ws] AddWatch req_id={rid} root={self.root}")
        for op, pt in self.recv_loop(idle):
            ev = self.parse_event(pt)
            if on_event:
                on_event(ev)
            else:
                self.log(f"[ws] {ev}")


# ------------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(prog="ws_events")
    ap.add_argument("--config")
    ap.add_argument("--host")
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--root")
    ap.add_argument("--connid")
    ap.add_argument("--ops-hash", type=int, default=DEFAULT_OPS_HASH)
    ap.add_argument("--raw", action="store_true", help="打印每帧原始明文 hex")
    ap.add_argument("--idle", type=float, default=120.0)
    a = ap.parse_args()

    cfg = {}
    if a.config and os.path.exists(a.config):
        cfg = json.load(open(a.config))
    for k in ("host", "user", "password", "root", "connid"):
        v = getattr(a, k, None)
        if v:
            cfg[k] = v
    cfg.setdefault("host", "192.168.1.10")
    cfg.setdefault("root", "/vol1/1000/SyncLab")
    from . import core as lnxsync

    tok = lnxsync.login(cfg["host"], cfg["user"], cfg["password"])
    sid = str(uuid.uuid4())
    print(f"[login] uid={tok.get('uid')} machineId={tok.get('machineId')}")
    cli = EventClient(cfg["host"], cfg["root"], tok.get("uid", 1000), cfg.get("connid"),
                      a.ops_hash, token=str(tok.get("token", "")))
    cli.connect(sid)
    print(f"[ws] 已握手 connid={cli.connid}")

    def on_ev(ev):
        print(json.dumps(ev, ensure_ascii=False, default=str))
        if a.raw:
            lp = getattr(cli, "last_plain", None)
            print("   raw:", lp.hex() if lp else ev)

    cli.watch({}, 3, a.idle, on_ev)


if __name__ == "__main__":
    main()
