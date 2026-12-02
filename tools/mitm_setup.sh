#!/bin/sh
# 在 VM106 上开启 5667 的 TLS 中间人。幂等：重复执行会重建证书/重启代理/重置 iptables 规则。
set -u

CERT=/tmp/mitm.crt
KEY=/tmp/mitm.key
LOG=/tmp/mitm5667.log
PORT=15667

echo "== 1. 生成自签证书 =="
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" -days 3 \
  -subj "/CN=192.168.1.10" 2>/dev/null && echo "cert ok"

echo "== 2. 停旧代理 =="
pkill -f mitm5667.py 2>/dev/null && sleep 1
rm -f "$LOG"

echo "== 3. 起代理 =="
nohup python3 /tmp/mitm5667.py --listen "$PORT" --upstream 127.0.0.1:5667 \
  --cert "$CERT" --key "$KEY" --log "$LOG" >/tmp/mitm.out 2>&1 &
sleep 1.5
ss -ltn 2>/dev/null | grep ":$PORT" || echo "!! 代理没监听"

echo "== 4. iptables REDIRECT 5667 -> $PORT =="
iptables -t nat -D PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports "$PORT" 2>/dev/null
iptables -t nat -A PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports "$PORT"
iptables -t nat -S PREROUTING 2>/dev/null | head -5

echo "== 5. 当前代理输出 =="
tail -5 /tmp/mitm.out 2>/dev/null
echo "== done =="
