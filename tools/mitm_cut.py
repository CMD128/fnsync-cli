#!/usr/bin/env python3
"""mitm_cut.py —— 在 5667 上做 TLS 中间人，可对 /sync/genapply 的请求体"半路剪断"。

目的：逼官方客户端走续传分支，从而抓到它发出的 x-offset / x-checksum（这两个头只在续传时出现）。

用法（VM106 root）:
    python3 tools/mitm_cut.py --listen 15667 --upstream 127.0.0.1:5667 \
        --cert /tmp/mitm.crt --key /tmp/mitm.key --log /tmp/cut.log --cut-after 5000000
"""
from __future__ import annotations
import argparse, socket, ssl, threading, time

LOG = None
LOCK = threading.Lock()
ARGS = None


def log(tag, data):
    if isinstance(data, str):
        data = data.encode()
    with LOCK:
        LOG.write(b"\n===== %s %s (%d bytes) =====\n" % (tag.encode(), time.strftime("%H:%M:%S").encode(), len(data)))
        LOG.write(data[:8000])
        LOG.write(b"\n")
        try:
            LOG.write(data[:8000].decode("latin1").encode())
        except Exception:
            pass
        LOG.write(b"\n")
        LOG.flush()


def handle(c, ctx, args):
    try:
        cc = ctx.wrap_socket(c, server_side=True)
    except Exception as e:
        log("TLS-FAIL", str(e))
        return
    up_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    up_ctx.check_hostname = False
    up_ctx.verify_mode = ssl.CERT_NONE
    try:
        up_ctx.set_alpn_protocols(["http/1.1"])
    except Exception:
        pass
    try:
        u = up_ctx.wrap_socket(socket.create_connection(args.upstream, timeout=10),
                               server_hostname=args.host)
    except Exception as e:
        log("UP-FAIL", str(e))
        return
    # 读请求头
    head = b""
    cc.settimeout(10)
    while b"\r\n\r\n" not in head:
        d = cc.recv(4096)
        if not d:
            return
        head += d
    h, _, rest = head.partition(b"\r\n\r\n")
    first = h.split(b"\r\n")[0].decode("latin1", "replace")
    log("REQ", head)
    if "genapply" in first and args.cut_after > 0:
        # 转发头 + 部分 body，然后双向掐断
        u.sendall(h + b"\r\n\r\n")
        sent = 0
        cc.settimeout(30)
        while sent < args.cut_after:
            d = cc.recv(min(65536, args.cut_after - sent))
            if not d:
                break
            u.sendall(d)
            sent += len(d)
        log("CUT", f"{first} cut after {sent} bytes mode={args.mode}")
        if args.mode == "stall":
            # 关键：不关闭任何一端，让服务端停在"body 没发完"的状态上，temp 才会保留
            end = time.time() + args.stall_seconds
            while time.time() < end:
                time.sleep(1.0)
            log("CUT", "stall 结束，关闭两端")
        try: u.close()
        except Exception: pass
        try: cc.close()
        except Exception: pass
        return
    # 普通透传
    u.sendall(h + b"\r\n\r\n" + rest)

    def pump(a, b, tag):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                log(tag, d)
                b.sendall(d)
        except Exception:
            pass
        finally:
            try: b.shutdown(socket.SHUT_WR)
            except Exception: pass

    t = threading.Thread(target=pump, args=(cc, u, "C->S"), daemon=True)
    t.start()
    pump(u, cc, "S->C")


def main():
    global LOG, ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=15667)
    ap.add_argument("--upstream", default="127.0.0.1:5667")
    ap.add_argument("--host", default="192.168.1.10")
    ap.add_argument("--cert", default="/tmp/mitm.crt")
    ap.add_argument("--key", default="/tmp/mitm.key")
    ap.add_argument("--log", default="/tmp/cut.log")
    ap.add_argument("--cut-after", type=int, default=0)
    ap.add_argument("--mode", choices=["stall", "close"], default="stall",
                    help="stall=停住不关（服务端会保留 temp），close=直接断开")
    ap.add_argument("--stall-seconds", type=float, default=90)
    ARGS = ap.parse_args()
    ARGS.upstream = (ARGS.upstream.split(":")[0], int(ARGS.upstream.split(":")[1]))
    LOG = open(ARGS.log, "ab", buffering=0)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(ARGS.cert, ARGS.key)
    try:
        ctx.set_alpn_protocols(["http/1.1"])      # 逼客户端降回 HTTP/1.1，否则 h2 里看不到请求行
    except Exception:
        pass
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", ARGS.listen))
    srv.listen(16)
    log("SRV", f"listen {ARGS.listen} -> {ARGS.upstream} cut_after={ARGS.cut_after}")
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c, ctx, ARGS), daemon=True).start()


if __name__ == "__main__":
    main()
