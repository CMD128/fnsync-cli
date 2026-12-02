#!/bin/sh
# fncap_run.sh start|stop —— 起/停「假服务端」并把客户端到 5667 的连接引过去。
#
# 用途：docs/97 §111 的对照实验——让官方客户端连到我们自己的服务端，
#      从而拿到会话密钥、把它的帧逐帧解成明文。
#
# 安全边界：
#   · 只改本机 iptables 的 PREROUTING（REDIRECT 5667→15667），stop 时删除；
#   · 非 WS 请求由 fncap_server.py 透传给真服务端；
#   · stop 之后必须确认服务恢复：ss -tn state established '( sport = :5667 )' 能看到
#     官方客户端的连接（否则它还在重连）。
set -eu
CERT=${CERT:-/tmp/mitm.crt}
KEY=${KEY:-/tmp/mitm.key}
LOG=${LOG:-/tmp/fncap.log}
PORT=${PORT:-15667}
UPSTREAM=${UPSTREAM:-127.0.0.1:5667}
HERE=$(cd "$(dirname "$0")" && pwd)

start() {
  [ -f "$CERT" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" \
      -days 3 -subj "/CN=192.168.1.10" 2>/dev/null
  pkill -f fncap_server.py 2>/dev/null || true
  sleep 0.3
  : > "$LOG"
  nohup python3 "$HERE/fncap_server.py" --listen "$PORT" --upstream "$UPSTREAM" \
      --cert "$CERT" --key "$KEY" --log "$LOG" >/tmp/fncap.out 2>&1 &
  sleep 1.5
  ss -ltn | grep -q ":$PORT" || { echo "!! 假服务端没监听 $PORT"; tail -5 /tmp/fncap.out; exit 1; }
  iptables -t nat -D PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports "$PORT" 2>/dev/null || true
  iptables -t nat -A PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports "$PORT"
  echo "fake server on :$PORT, redirect 5667 -> $PORT 已生效；日志 $LOG"
  echo "触发客户端重连：systemctl restart sync_server"
}

stop() {
  iptables -t nat -D PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports "$PORT" 2>/dev/null || true
  pkill -f fncap_server.py 2>/dev/null || true
  iptables -t nat -S PREROUTING | grep -q "15667" && echo "!! 仍残留 REDIRECT 规则" || echo "redirect 已撤"
  sleep 6
  echo "--- 服务恢复检查（应看到 192.168.1.11 -> 5667 ESTAB）---"
  ss -tn state established '( sport = :5667 )' || true
}

case "${1:-}" in
  start) start ;;
  stop)  stop ;;
  *) echo "用法: $0 start|stop" >&2; exit 2 ;;
esac
