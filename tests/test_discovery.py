"""mDNS 发现的解析部分：不联网，用手工构造的报文。"""
from __future__ import annotations

import struct

import pytest

from fnsync import discovery


def _name(n: str) -> bytes:
    out = b""
    for part in n.split("."):
        if part:
            out += bytes([len(part)]) + part.encode()
    return out + b"\x00"


def test_build_query():
    q = discovery._build_query("_trim._tcp.local")
    assert q[:2] == b"\x00\x00"                     # id=0
    assert struct.unpack(">H", q[4:6])[0] == 1      # qdcount=1
    assert q.endswith(struct.pack(">HH", 12, 1))    # PTR / IN


def test_read_name_compression():
    """名字压缩：指针指回前面的 "local"，拼成 abc.local。"""
    head = _name("local")                 # 偏移 0 开始
    buf = head + b"\x03abc\xc0\x00"      # \xc0\x00 = 指回偏移 0
    name, end = discovery._read_name(buf, len(head))
    assert name == "abc.local"
    assert end == len(buf)


def _txt(kv: dict) -> bytes:
    item = ";".join(f"{k}={v}" for k, v in kv.items()).encode()
    return bytes([len(item)]) + item


def _packet(svc: str, host: str, ip: bytes, port: int, txt: dict) -> bytes:
    hdr = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0)
    srv_name = _name(f"NAS.{svc}")
    body = b""
    # SRV
    body += srv_name + struct.pack(">HHIH", 33, 1, 120, 6 + len(_name(host)))
    body += struct.pack(">HH", 0, 0) + struct.pack(">H", port) + _name(host)
    # TXT
    t = _txt(txt)
    body += srv_name + struct.pack(">HHIH", 16, 1, 120, len(t)) + t
    # A
    body += _name(host) + struct.pack(">HHIH", 1, 1, 120, 4) + ip
    return hdr + body


def test_parse_packet():
    pkt = _packet("_trim._tcp.local", "NAS.local", bytes([192, 168, 1, 10]), 5666,
                  {"machineId": "abc", "https": "5667", "rev": "1.2.1102", "inited": "1"})
    recs = discovery.parse_packet(pkt)
    kinds = {r[1]: r[2] for r in recs}
    assert kinds[33] == ("NAS.local", 5666)
    assert kinds[16]["machineId"] == "abc"
    assert kinds[16]["https"] == "5667"       # 分号分隔的 TXT 要拆开
    assert kinds[1] == "192.168.1.10"


def test_parse_packet_garbage():
    assert discovery.parse_packet(b"") == []
    assert discovery.parse_packet(b"\x00" * 5) == []
