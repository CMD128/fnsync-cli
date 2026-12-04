#!/usr/bin/env python3
"""discovery.py —— 局域网设备发现（mDNS / DNS-SD，无第三方依赖）。

官方客户端用 mDNS 找同网段的 fnOS（`fn-sync-client.exe` 里有 `._tcp.local.` 校验串和
`mdns.discoverDevices` 文案）。实测 NAS 会广播：

    DEMO-NAS._trim._tcp.local
      SRV: DEMO-NAS.local:5666
      TXT: machineId=…;inited=1;rev=1.2.1102;https=5667;modelId=0x0A9880
      A:   192.168.1.10

所以服务类型是 `_trim._tcp`，登录端口取 SRV 的 5666，数据端口取 TXT 里的 `https=…`。
这里只做 query + 解析，不需要 avahi/dbus。
"""
from __future__ import annotations

import socket
import struct
import time

MDNS_ADDR = ("224.0.0.251", 5353)
DEFAULT_SERVICE = "_trim._tcp.local"


def _encode_name(name: str) -> bytes:
    out = b""
    for part in name.split("."):
        if part:
            out += bytes([len(part)]) + part.encode("utf-8")
    return out + b"\x00"


def _build_query(name: str, qtype: int = 12) -> bytes:
    """qtype: 12=PTR, 33=SRV, 16=TXT, 1=A"""
    return struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + _encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(buf: bytes, i: int):
    parts, hops = [], 0
    while True:
        if i >= len(buf):
            return "", i
        ln = buf[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[i + 1]
            if hops > 8:
                return ".".join(parts), i + 2
            sub, _ = _read_name(buf, ptr)
            parts.append(sub)
            hops += 1
            i += 2
            break
        parts.append(buf[i + 1:i + 1 + ln].decode("utf-8", "replace"))
        i += 1 + ln
    return ".".join(p for p in parts if p), i


def parse_packet(buf: bytes):
    """返回 [(name, type, value, ttl)]，value 对 PTR/SRV/TXT/A 做了解码。"""
    if len(buf) < 12:
        return []
    _, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", buf[:12])
    i = 12
    for _ in range(qd):
        _, i = _read_name(buf, i)
        i += 4
    out = []
    for _ in range(an + ns + ar):
        if i >= len(buf):
            break
        name, i = _read_name(buf, i)
        if i + 10 > len(buf):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        rdata = buf[i:i + rdlen]
        i += rdlen
        val = None
        try:
            if rtype == 12:                                   # PTR
                val, _ = _read_name(buf, i - rdlen)
            elif rtype == 33 and len(rdata) >= 6:             # SRV
                port = struct.unpack(">H", rdata[4:6])[0]
                tgt, _ = _read_name(buf, i - rdlen + 6)
                val = (tgt, port)
            elif rtype == 16:                                 # TXT
                txt, j = {}, 0
                while j < len(rdata):
                    ln = rdata[j]
                    item = rdata[j + 1:j + 1 + ln].decode("utf-8", "replace")
                    # 实测 NAS 把整串塞进一条 TXT：`machineId=…;inited=1;rev=…;https=5667`
                    for piece in item.split(";"):
                        k, _, v = piece.partition("=")
                        if k:
                            txt[k] = v
                    j += 1 + ln
                val = txt
            elif rtype == 1 and len(rdata) == 4:              # A
                val = socket.inet_ntoa(rdata)
        except Exception:
            val = None
        out.append((name, rtype, val, ttl))
    return out


def discover(timeout: float = 3.0, service: str = DEFAULT_SERVICE, extra_a_lookup: bool = True):
    """扫同网段的 fnOS，返回设备列表（按地址去重，稳定的字段顺序）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", 0))
        s.settimeout(0.5)
        for q in (service, "_services._dns-sd._udp.local"):
            try:
                s.sendto(_build_query(q), MDNS_ADDR)
            except OSError:
                pass
        srv, txt, addr, names = {}, {}, {}, {}
        end = time.time() + max(0.5, timeout)
        while time.time() < end:
            try:
                data, _src = s.recvfrom(9000)
            except socket.timeout:
                continue
            for name, rtype, val, _ttl in parse_packet(data):
                if rtype == 33 and isinstance(val, tuple):
                    srv[name] = val
                elif rtype == 16 and isinstance(val, dict):
                    txt[name] = val
                elif rtype == 1 and isinstance(val, str):
                    addr[name] = val
                elif rtype == 12 and isinstance(val, str):
                    names[name] = val
    finally:
        s.close()

    svc_suffix = "." + service if not service.endswith("local") else service
    out = []
    for name, (target, port) in srv.items():
        if service.rstrip(".") not in name:
            continue
        info = txt.get(name, {})
        hostname = target.rstrip(".")
        ip = addr.get(hostname) or addr.get(target) or ""
        out.append({
            "name": (name[: -len(svc_suffix)] if name.endswith(svc_suffix) else name.split(".")[0]).rstrip("."),
            "host": ip or hostname,
            "hostname": hostname,
            "login_port": port or 5666,
            "http_port": 443,
            "data_port": int(info.get("https") or 5667),
            "machine_id": info.get("machineId", ""),
            "model": info.get("modelId", ""),
            "version": info.get("rev", ""),
            "inited": info.get("inited", ""),
            "address": ip,
        })
    # 去重（同名多播报文会重复）
    seen, uniq = set(), []
    for d in sorted(out, key=lambda x: x["name"]):
        key = (d["name"], d["host"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(d)
    return uniq


def main(argv=None) -> int:
    import argparse
    import json
    ap = argparse.ArgumentParser(prog="fnsync-discover", description="扫描局域网里的 fnOS 设备（mDNS）")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--service", default=DEFAULT_SERVICE)
    a = ap.parse_args(argv)
    devs = discover(a.timeout, a.service)
    out = {"count": len(devs), "devices": devs}
    if not devs:
        out["hint"] = (
            "没扫到设备。常见原因："
            "① 不在同一个二层网段（VPN / 容器 / 跨 VLAN 都会让组播过不来）；"
            "② NAS 侧 mDNS 没开（fnOS 里叫「设备发现 / 局域网发现」）；"
            "③ 本机没有组播出口（容器里跑要 --network host）。"
            "已知地址时可以直接用 --host 跳过发现。"
        )
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if devs else 1


if __name__ == "__main__":
    raise SystemExit(main())
