"""透明 TCP 中继：到 5667 的单条连接累计转发超过 CUT 字节就停住（不关），
服务端因此停在 'body 没发完'，temp 保留；客户端重试时 /sync/upload 就会报 offset。"""
import socket, sys, threading, time
UP = ("127.0.0.1", 5667)
CUT = int(sys.argv[1]) if len(sys.argv) > 1 else 3_000_000
STALL = int(sys.argv[2]) if len(sys.argv) > 2 else 180
MODE = sys.argv[3] if len(sys.argv) > 3 else "stall"     # stall | close | once
CUT_ONCE = MODE in ("once", "close")
_cut_done = [False]

def pump(a, b, cut_at=None):
    total = 0
    if cut_at is not None and CUT_ONCE and _cut_done[0]:
        cut_at = None
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            if cut_at is not None and total + len(d) > cut_at:
                b.sendall(d[:max(0, cut_at - total)]); total = cut_at
                _cut_done[0] = True
                if MODE == "close":
                    print(f"[cut] {total}B 后立即关闭（mode=close）", flush=True)
                    break
                print(f"[cut] {total}B 后停住 {STALL}s (once={CUT_ONCE})", flush=True)
                time.sleep(STALL); break
            b.sendall(d); total += len(d)
    except Exception:
        pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except Exception: pass

def handle(c):
    try:
        u = socket.create_connection(UP, timeout=10); u.settimeout(None)
    except Exception:
        c.close(); return
    threading.Thread(target=pump, args=(c, u, CUT), daemon=True).start()
    pump(u, c, None)

srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 15700)); srv.listen(32)
print("listen 15700 -> 127.0.0.1:5667 cut", CUT, flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
