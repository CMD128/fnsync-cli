#!/usr/bin/env python3
"""极简 pcap 解析：把 TCP 载荷拼成流，找出 HTTP 请求/响应，打印指定 URI 的**完整请求头**。

用途：抓到的 fnOS /sync/* 请求要看清 `x-tm` / `x-nonce` / `x-sign` / `Authorization` 的真值，
但机器上没有 tshark，于是自己拆 libpcap（无依赖）。

用法:
    tools/pcap_http.py lab/pcap/xxx.pcap --match /sync/
    tools/pcap_http.py lab/pcap/xxx.pcap --body          # 连带打印 body 前 400 字节
"""

from __future__ import annotations

import argparse
import collections
import struct
import sys


def read_pcap(path: str):
    with open(path, "rb") as fh:
        data = fh.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit(f"unknown magic {magic!r}")
    _, _, _, _, _, snaplen, linktype = struct.unpack(endian + "IHHiIII", data[:24])
    off = 24
    n = len(data)
    while off + 16 <= n:
        ts_s, ts_us, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        yield ts_s, ts_us, pkt, linktype


def payload_of(pkt: bytes, linktype: int):
    """只处理 Ethernet(1) / Linux cooked(113)，返回 (src, sport, dst, dport, payload)。"""
    if linktype == 1:
        if len(pkt) < 14:
            return None
        eth_type = struct.unpack(">H", pkt[12:14])[0]
        l3 = pkt[14:]
    elif linktype == 113:
        if len(pkt) < 16:
            return None
        eth_type = struct.unpack(">H", pkt[14:16])[0]
        l3 = pkt[16:]
    else:
        return None
    if eth_type != 0x0800 or len(l3) < 20:
        return None
    ihl = (l3[0] & 0x0F) * 4
    proto = l3[9]
    if proto != 6:
        return None
    tcp = l3[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack(">HH", tcp[:4])
    doff = (tcp[12] >> 4) * 4
    body = tcp[doff:]
    src = ".".join(str(b) for b in l3[12:16])
    dst = ".".join(str(b) for b in l3[16:20])
    return src, sport, dst, dport, body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--match", default="/sync/")
    ap.add_argument("--body", action="store_true")
    ap.add_argument("--max", type=int, default=40)
    a = ap.parse_args()

    flows = collections.defaultdict(bytearray)
    for _ts, _us, pkt, lt in read_pcap(a.pcap):
        got = payload_of(pkt, lt)
        if not got:
            continue
        src, sport, dst, dport, body = got
        if not body:
            continue
        flows[(src, sport, dst, dport)] += body

    shown = 0
    for key, buf in flows.items():
        data = bytes(buf)
        pos = 0
        while shown < a.max:
            m = -1
            for verb in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD "):
                i = data.find(verb, pos)
                if i >= 0 and (m < 0 or i < m):
                    m = i
            if m < 0:
                break
            end = data.find(b"\r\n\r\n", m)
            if end < 0:
                break
            head = data[m:end].decode("utf-8", "replace")
            line = head.split("\r\n", 1)[0]
            if a.match in line:
                shown += 1
                print("=" * 96)
                print(f"[flow {key[0]}:{key[1]} -> {key[2]}:{key[3]}]")
                print(head)
                if a.body:
                    print("---- body ----")
                    print(data[end + 4:end + 4 + 400].decode("utf-8", "replace"))
            pos = end + 4
        if shown >= a.max:
            break
    print(f"\n共匹配 {shown} 个请求")
    return 0


if __name__ == "__main__":
    sys.exit(main())
