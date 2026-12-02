#!/bin/sh
# 飞牛同步 · 自研 Linux 客户端 demo（在 fnOS 实验机 VM106 上跑）
#
# 前置：
#   - 抓包钩子把 /sync/* 明文落在 /tmp/sniff8.log（LD_PRELOAD=/opt/sniff8.so）
#   - 有 python3 + python3-cryptography
#   - 从日志里能取到一次 x-user-token / x-connid / authorization
#
# 用法：
#   ./demo.sh [抓包日志] [token] [connid]
#   ./demo.sh /tmp/sniff8.log
#
# 不带参数时自动从日志里解析 token / connid / authorization。

set -e

LOG=${1:-/tmp/sniff8.log}
TOKEN=$2
CONNID=$3
HOST=${HOST:-127.0.0.1:5667}
ROOT=${ROOT:-/vol1/1000/SyncLab}
CLIENT=${CLIENT:-/tmp/fnsync_client.py}
KEYGRAB=${KEYGRAB:-/tmp/fnsync_keygrab.py}

[ -f "$LOG" ] || { echo "找不到抓包日志 $LOG" >&2; exit 1; }
[ -f "$CLIENT" ] || { echo "找不到 $CLIENT（先 scp tools/fnsync_client.py 过来）" >&2; exit 1; }
[ -f "$KEYGRAB" ] || { echo "找不到 $KEYGRAB" >&2; exit 1; }

if [ -z "$TOKEN" ]; then
    TOKEN=$(grep -ao 'x-user-token: \S*' "$LOG" | tail -1 | awk '{print $2}')
fi
if [ -z "$CONNID" ]; then
    CONNID=$(grep -ao 'x-connid: [0-9]*' "$LOG" | tail -1 | awk '{print $2}')
fi
AUTH=$(grep -ao 'authorization: Bearer \S*' "$LOG" | tail -1 | sed 's/.*Bearer //')

echo "== token=$TOKEN"
echo "== connid=$CONNID"

echo "== 取会话密钥"
K=$(python3 "$KEYGRAB" --auth "$AUTH" | sed -n 's/^K=//p')
[ -n "$K" ] || { echo "取密钥失败" >&2; exit 1; }
export K
echo "   K=$K"

echo "== travel（拉清单）"
python3 "$CLIENT" --host "$HOST" --token "$TOKEN" --connid "$CONNID" --root "$ROOT" travel | head -3

echo "== get（下载 fromnas.txt）"
python3 "$CLIENT" --host "$HOST" --token "$TOKEN" --connid "$CONNID" --root "$ROOT" \
    get "$ROOT/fromnas.txt" /tmp/demo-got.txt | tail -2
echo "   内容: $(cat /tmp/demo-got.txt)"

echo "== put（上传 demo.txt）"
printf 'demo from linux client %s\n' "$(date +%s)" > /tmp/demo-up.txt
python3 "$CLIENT" --host "$HOST" --token "$TOKEN" --connid "$CONNID" --root "$ROOT" \
    put /tmp/demo-up.txt "$ROOT/demo.txt" | tail -1
echo "   NAS 上: $(ls -la "$ROOT/demo.txt" 2>/dev/null || echo 未创建)"

echo "== done"
