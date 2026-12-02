#!/usr/bin/env python3
"""mitm5667.py —— 在 NAS 本机终止 TLS，抓 5667 上 /sync 的明文（含 x-sign 等头部）。

客户端日志明确写着「开始WebSocket握手（忽略证书错误）」，所以自签证书可以被接受。

链路：
    客户端 --TLS--> 本脚本(15667) --TLS--> 127.0.0.1:5667

用法（root）:
    python3 mitm5667.py --listen 15667 --upstream 127.0.0.1:5667 \
        --cert /tmp/mitm.crt --key /tmp/mitm.key --log /tmp/mitm5667.log
"""

from __future__ import annotations

import argparse
import socket
import ssl
import threading
import time

LOG_LOCK = threading.Lock()
LOGF = None


def log(tag: str, data: bytes) -> None:
    if not data:
        return
    ts = time.strftime("%H:%M:%S")
    with LOG_LOCK:
        LOGF.write(b"\n===== %s %s (%d bytes) =====\n" % (tag.encode(), ts.encode(), len(data)))
        LOGF.write(data.hex().encode() + b"\n")
        # 可打印预览（HTTP 头部一眼能看）
        pretty = "".join(chr(c) if 32 <= c < 127 else "." for c in data)
        LOGF.write(pretty.encode("latin1", "replace") + b"\n")
        LOGF.flush()


def pipe(src, dst, tag):
    try:
        while True:
            d = src.recv(65536)
            if not d:
                break
            log(tag, d)
            dst.sendall(d)
    except Exception as e:
        log(tag + "/ERR", str(e).encode())
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass


def handle(conn, addr, sctx, upstream, tag_prefix):
    try:
        tc = sctx.wrap_socket(conn, server_side=True)
    except Exception as e:
        log("TLS-ACCEPT-FAIL", f"{addr} {e}".encode())
        try:
            conn.close()
        except Exception:
            pass
        return
    try:
        rc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        rc.check_hostname = False
        rc.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(upstream, timeout=10)
        rc_sock = rc.wrap_socket(raw, server_hostname="192.168.1.10")
    except Exception as e:
        log("UPSTREAM-FAIL", str(e).encode())
        tc.close()
        return
    t1 = threading.Thread(target=pipe, args=(tc, rc_sock, tag_prefix + "C->S"), daemon=True)
    t2 = threading.Thread(target=pipe, args=(rc_sock, tc, tag_prefix + "S->C"), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    try:
        tc.close()
    except Exception:
        pass
    try:
        rc_sock.close()
    except Exception:
        pass


def main():
    global LOGF
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=15667)
    ap.add_argument("--upstream", default="127.0.0.1:5667")
    ap.add_argument("--cert", default="/tmp/mitm.crt")
    ap.add_argument("--key", default="/tmp/mitm.key")
    ap.add_argument("--log", default="/tmp/mitm5667.log")
    a = ap.parse_args()
    host, port = a.upstream.rsplit(":", 1)
    upstream = (host, int(port))

    LOGF = open(a.log, "ab", buffering=0)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(a.cert, a.key)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", a.listen))
    srv.listen(16)
    log("START", f"listen={a.listen} upstream={upstream}".encode())
    n = 0
    while True:
        conn, addr = srv.accept()
        n += 1
        threading.Thread(
            target=handle, args=(conn, addr, sctx, upstream, f"#{n} "), daemon=True
        ).start()


if __name__ == "__main__":
    main()
