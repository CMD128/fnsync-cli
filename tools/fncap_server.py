#!/usr/bin/env python3
"""fncap_server.py —— 假服务端（WS 对照实验用）

接管官方客户端到 5667 的 /sync/event/register，**自己出 X25519 公钥**，
因此 `K = X25519(自己私钥, 客户端公钥)` 可算，客户端帧可以逐帧解成明文。

这是 docs/97 §111 里"拿真实客户端做对照"的核心工具：
  · 只读地看真客户端发了什么（HandShakeReq → Perm → CtlAction/AddWatch）；
  · 可以对它回包做实验（例如回 `22 00` HandShakeResp 让客户端继续）。

两个必须做对的细节（都踩过）：
  1. `Sec-WebSocket-Accept` 必须 = b64(sha1(key + GUID))，否则 tungstenite 连上即断；
  2. 101 之后**服务端先发** `12 3e 0a 3c <60B 封装公钥>`，客户端才肯发数据帧。

非 WS 请求原样透传给真服务端（127.0.0.1:5667），不影响数据面。

用法（VM106 root，配合 tools/fncap_run.sh start|stop）:
    python3 tools/fncap_server.py --listen 15667 --upstream 127.0.0.1:5667 \
        --cert /tmp/mitm.crt --key /tmp/mitm.key --log /tmp/fncap.log

非 /sync/event/register 的请求原样透传给真服务端（TLS），因此不影响数据面。
"""
from __future__ import annotations
import argparse, base64, os, socket, ssl, struct, threading, time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

AEAD_KEY = b"Aef72m9S13^pOmz37PRh10INt2v0x#bn"
LOCK = threading.Lock()
LOG = None


def log(tag, msg):
    line = f"{time.strftime('%H:%M:%S')} [{tag}] {msg}"
    print(line, flush=True)
    with LOCK:
        LOG.write(line + "\n")
        LOG.flush()


# ---------------------------------------------------------------- protobuf
def rv(b, i):
    sh = 0; v = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7F) << sh
        if not c & 0x80: return v, i
        sh += 7


def pb_fields(b):
    i = 0
    out = []
    try:
        while i < len(b):
            key, i = rv(b, i)
            fn, wt = key >> 3, key & 7
            if wt == 0:
                v, i = rv(b, i)
            elif wt == 2:
                ln, i = rv(b, i); v = b[i:i + ln]; i += ln
            elif wt == 5:
                v = b[i:i + 4]; i += 4
            elif wt == 1:
                v = b[i:i + 8]; i += 8
            else:
                return out + [(fn, f"WT{wt}", b"")]
            out.append((fn, wt, v))
    except Exception:
        return out
    return out


def pb_pretty(b, depth=0, maxd=3):
    parts = []
    for fn, wt, v in pb_fields(b):
        if wt == 0:
            parts.append(f"{fn}varint={v}")
        elif wt == 2:
            sub = None
            if depth < maxd and v and len(v) <= 512:
                sp = pb_pretty(v, depth + 1, maxd)
                if "?" not in sp:
                    sub = sp
            txt = ""
            try:
                s = v.decode()
                if all(32 <= ord(c) < 127 for c in s):
                    txt = f' "{s}"'
            except Exception:
                pass
            parts.append(f"{fn}bytes[{len(v)}]{txt}" + (f"{{{sub}}}" if sub else ""))
        else:
            parts.append(f"{fn}wt{wt}[{len(v)}]")
    return "?" if not parts else ", ".join(parts)


# ------------------------------------------------------------------- framed
def ws_frames(sock, timeout=600):
    sock.settimeout(timeout)
    buf = b""
    while True:
        try:
            d = sock.recv(65536)
        except Exception:
            return
        if not d:
            return
        buf += d
        while True:
            if len(buf) < 2:
                break
            b0, b1 = buf[0], buf[1]
            op, ln, off = b0 & 0x0F, b1 & 0x7F, 2
            masked = b1 & 0x80
            if ln == 126:
                if len(buf) < 4: break
                ln = struct.unpack(">H", buf[2:4])[0]; off = 4
            elif ln == 127:
                if len(buf) < 10: break
                ln = struct.unpack(">Q", buf[2:10])[0]; off = 10
            mk = None
            if masked:
                if len(buf) < off + 4: break
                mk = buf[off:off + 4]; off += 4
            if len(buf) < off + ln: break
            pl = buf[off:off + ln]
            if mk:
                pl = bytes(c ^ mk[i % 4] for i, c in enumerate(pl))
            buf = buf[off + ln:]
            yield op, pl


def ws_send(sock, payload, op=2):
    n = len(payload)
    if n < 126:
        hdr = bytes([0x80 | op, n])
    elif n < 65536:
        hdr = bytes([0x80 | op, 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([0x80 | op, 127]) + struct.pack(">Q", n)
    sock.sendall(hdr + payload)


def seal_fixed(pt: bytes) -> bytes:
    """AEAD_KEY 封（服务端公钥通道，nonce 12 零）"""
    n12 = bytes(12)
    return n12 + ChaCha20Poly1305(AEAD_KEY).encrypt(n12, pt, None)


def unseal_fixed(blob: bytes):
    for lo, hi in ((0, 12), (12, 0)):
        n12 = blob[:12] if lo == 0 else blob[-12:]
        body = blob[12:] if lo == 0 else blob[:-12]
        try:
            return ChaCha20Poly1305(AEAD_KEY).decrypt(n12, body, None)
        except Exception:
            continue
    return None


def relay(client, upstream_host, upstream_port, head):
    """非 WS 请求：原样透传"""
    try:
        us = socket.create_connection((upstream_host, upstream_port), timeout=10)
        us.sendall(head)
    except Exception as e:
        log("relay", f"upstream fail {e}")
        return

    def pump(a, b, tag):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except Exception:
            pass
        finally:
            try: b.shutdown(socket.SHUT_WR)
            except Exception: pass

    t1 = threading.Thread(target=pump, args=(client, us, "c2s"), daemon=True)
    t1.start()
    pump(us, client, "s2c")
    t1.join(timeout=30)


def handle_ws(client, head, args):
    """自己当服务端：出公钥 -> ECDH -> 解密客户端帧"""
    hdr = head.decode("latin1")
    lines = hdr.split("\r\n")
    log("ws", f"upgrade request: {lines[0]}")
    for ln in lines[1:]:
        if not ln:
            continue
        k, _, v = ln.partition(":")
        k = k.strip().lower()
        log("hdr", f"  RAW {ln[:160]}")
        if k in ("x-ws-wire-format", "x-client-version", "x-connid", "x-sessionid", "x-client", "cookie", "x-sign"):
            show = v.strip()
            if k == "x-client":
                blob = base64.b64decode(show)
                pt = unseal_fixed(blob)
                log("ws", f"  x-client: {len(blob)}B -> pubkey={pt.hex() if pt else None}")
                if pt:
                    try:
                        args.client_pub = X25519PublicKey.from_public_bytes(pt)
                    except Exception:
                        pass
            elif k == "x-sign":
                log("ws", f"  x-sign: {len(show)}B")
            else:
                log("ws", f"  {k}: {show}")

    # 101 —— Sec-WebSocket-Accept 必须按 RFC6455 计算，tungstenite 会校验
    import hashlib
    accept = None
    for ln in hdr.split("\r\n"):
        k, _, v = ln.partition(":")
        if k.strip().lower() == "sec-websocket-key":
            accept = base64.b64encode(hashlib.sha1(
                (v.strip() + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    acc = accept or base64.b64encode(os.urandom(20)).decode()
    log("ws", f"  accept={acc}")
    resp = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {acc}\r\nx-server-version: 0.20.12\r\n"
            "x-server-settings: CAEQAA==\r\nx-ws-wire-format: protobuf\r\n\r\n")
    client.sendall(resp.encode())
    log("ws", "sent 101")

    priv = X25519PrivateKey.generate()
    mypub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sealed = seal_fixed(mypub)
    frame = b"\x12\x3e\x0a\x3c" + sealed
    ws_send(client, frame)
    log("ws", f"sent ServerPubKey frame {len(frame)}B sealed={sealed.hex()}")

    key = None
    if args.client_pub is not None:
        key = priv.exchange(args.client_pub)
        log("ws", f"session key (raw ECDH) = {key.hex()}")

    n = 0
    responded = False
    for op, pl in ws_frames(client):
        n += 1
        log("ws", f"<- frame#{n} op={op} len={len(pl)} hex={pl.hex()}")
        if op == 8:
            log("ws", "close frame")
            return
        if key is None:
            continue
        # 候选布局 A: nonce12 || ct
        done = False
        for tag, n12, body in (
            ("A nonce=hdr", pl[:12], pl[12:]),
            ("B nonce=zeros", bytes(12), pl),
            ("C nonce=tail", pl[-12:], pl[:-12]),
        ):
            if done:
                break
            try:
                pt = ChaCha20Poly1305(key).decrypt(n12, body, None)
            except Exception:
                continue
            done = True
            log("ws", f"   DECRYPT OK [{tag}] len={len(pt)} hex={pt.hex()}")
            try:
                log("ws", f"   text={pt.decode()}")
            except Exception:
                log("ws", f"   pb: {pb_pretty(pt)}")
            if pt == b"\x1a\x00" and not responded:
                responded = True
                n12 = bytes(4) + struct.pack("<I", 1) + bytes(4)
                reply = n12 + ChaCha20Poly1305(key).encrypt(n12, b"\x22\x00", None)
                ws_send(client, reply)
                log("ws", "   >> replied HandShakeResp 2200")
    log("ws", f"client frames total={n}")


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=15667)
    ap.add_argument("--upstream", default="127.0.0.1:5667")
    ap.add_argument("--cert", default="/tmp/mitm.crt")
    ap.add_argument("--key", default="/tmp/mitm.key")
    ap.add_argument("--log", default="/tmp/fncap.log")
    args = ap.parse_args()
    args.client_pub = None
    uh, _, up = args.upstream.partition(":")
    LOG = open(args.log, "a", buffering=1)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.listen))
    srv.listen(16)
    log("srv", f"listening :{args.listen} upstream={args.upstream}")

    while True:
        conn, addr = srv.accept()
        log("srv", f"conn from {addr}")
        threading.Thread(target=serve, args=(conn, addr, ctx, args), daemon=True).start()


def serve(conn, addr, ctx, args):
    try:
        tc = ctx.wrap_socket(conn, server_side=True)
    except Exception as e:
        log("tls", f"accept fail {e}")
        try: conn.close()
        except Exception: pass
        return
    head = b""
    tc.settimeout(10)
    while b"\r\n\r\n" not in head:
        d = tc.recv(4096)
        if not d:
            return
        head += d
    h, _, rest = head.partition(b"\r\n\r\n")
    first = h.split(b"\r\n")[0].decode("latin1")
    path = first.split(" ")[1] if " " in first else ""
    if path.startswith("/sync/event/register"):
        if rest:
            log("ws", f"pre-read {len(rest)}B: {rest.hex()}")
        handle_ws(tc, head, args)
    else:
        relay(tc, *args.upstream.split(":"), head)


if __name__ == "__main__":
    main()
