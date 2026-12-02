#!/usr/bin/env python3
"""从 Go 二进制里挖 FileDescriptorProto：定位 `*.proto` rawDesc，解出消息/字段/枚举。

Go 的 protobuf 生成代码把整个 FileDescriptorProto 以字节字面量嵌进 .rodata，
开头就是 `0x0a <len> "<name>.proto"`。所以只要扫到这个签名，就能把 schema 完整解出来，
不需要 protoc、不需要符号表。

用法：
    tools/proto_scan.py extract/libtrimcon.dll                 # 列出所有 proto + 消息清单
    tools/proto_scan.py extract/libtrimcon.dll --file msg.proto  # 只详列某个 proto
    tools/proto_scan.py extract/libtrimcon.dll --json out.json   # 落盘
"""

from __future__ import annotations

import json
import sys

WIRE = {0: "varint", 1: "fixed64", 2: "bytes", 5: "fixed32"}

# descriptor.proto: FileDescriptorProto / DescriptorProto / FieldDescriptorProto / EnumDescriptorProto
FDP = {1: "name", 2: "package", 3: "dependency", 4: "message_type", 5: "enum_type", 12: "syntax"}
DP = {1: "name", 2: "field", 3: "nested_type", 4: "enum_type", 6: "extension", 8: "oneof_decl"}
FD = {1: "name", 3: "number", 4: "label", 5: "type", 6: "type_name", 10: "json_name", 17: "proto3_optional"}
EN = {1: "name", 2: "value"}
EV = {1: "name", 2: "number"}
OD = {1: "name"}

LABEL = {1: "optional", 2: "required", 3: "repeated"}
TYPE = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32", 6: "fixed64", 7: "fixed32",
    8: "bool", 9: "string", 10: "group", 11: "message", 12: "bytes", 13: "uint32", 14: "enum",
    15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64",
}


def varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = val = 0
    while True:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7


def parse(buf: bytes) -> list[tuple[int, int, object]]:
    """通用 wire-format 解析：返回 [(field, wiretype, value)]。"""
    out, i, n = [], 0, len(buf)
    while i < n:
        try:
            key, i = varint(buf, i)
        except IndexError:
            break
        field, wire = key >> 3, key & 7
        if field == 0:
            break
        try:
            if wire == 0:
                v, i = varint(buf, i)
            elif wire == 2:
                ln, i = varint(buf, i)
                v = buf[i:i + ln]
                i += ln
                if len(v) != ln:
                    break
            elif wire == 5:
                v = buf[i:i + 4]
                i += 4
            elif wire == 1:
                v = buf[i:i + 8]
                i += 8
            else:
                break
        except (IndexError, ValueError):
            break
        out.append((field, wire, v))
    return out


def as_dict(buf: bytes, schema: dict[int, str]) -> dict:
    d: dict = {}
    for field, wire, v in parse(buf):
        key = schema.get(field)
        if key is None:
            key = f"#{field}"
        if isinstance(v, bytes):
            try:
                s = v.decode("utf-8")
                val = s if s.isprintable() else v
            except UnicodeDecodeError:
                val = v
        else:
            val = v
        if isinstance(val, (int, float)) or isinstance(val, str):
            if field in (4, 3) and isinstance(val, str) and key in ("message_type", "enum_type", "dependency"):
                d.setdefault(key, []).append(val)
            else:
                d[key] = val
        else:
            d.setdefault(f"_{key}_raw", []).append(len(v))
    return d


def find_descriptors(blob: bytes) -> list[tuple[int, str]]:
    """扫 `0a <len> "<x>.proto"` 签名。"""
    hits: list[tuple[int, str]] = []
    i = 0
    pat = b".proto"
    while True:
        j = blob.find(pat, i)
        if j < 0:
            break
        i = j + 1
        # 往前找 0x0a <len> 且 len 恰好覆盖到 ".proto" 末尾
        for back in range(1, 80):
            if j - back < 0:
                break
            if blob[j - back] != 0x0A:
                continue
            ln_off = j - back + 1
            try:
                ln, after = varint(blob, ln_off)
            except IndexError:
                continue
            if after + ln == j + len(pat) and ln >= 6:
                name = blob[after:after + ln].decode("utf-8", "replace")
                if name.endswith(".proto"):
                    hits.append((j - back, name))
                break
    # 去重（同名字取首个）
    seen, out = set(), []
    for off, name in hits:
        if name in seen:
            continue
        seen.add(name)
        out.append((off, name))
    return out


def decode_fdp(blob: bytes, off: int) -> dict:
    body = parse(blob[off:off + 400_000])
    fdp = {"name": "", "package": "", "syntax": "", "messages": [], "enums": []}
    for field, wire, v in body:
        if field == 1 and isinstance(v, bytes):
            fdp["name"] = v.decode("utf-8", "replace")
        elif field == 2 and isinstance(v, bytes):
            fdp["package"] = v.decode("utf-8", "replace")
        elif field == 12 and isinstance(v, bytes):
            fdp["syntax"] = v.decode("utf-8", "replace")
        elif field == 4 and isinstance(v, bytes):
            msg = as_dict(v, DP)
            entry = {"name": msg.get("name", ""), "fields": [], "nested": [], "oneofs": []}
            for f2, w2, v2 in parse(v):
                if f2 == 2 and isinstance(v2, bytes) and w2 == 2:
                    f = as_dict(v2, FD)
                    label = LABEL.get(f.get("label"), str(f.get("label")))
                    ty = TYPE.get(f.get("type"), str(f.get("type")))
                    tn = f.get("type_name", "")
                    entry["fields"].append(
                        {
                            "name": f.get("name", ""),
                            "num": f.get("number"),
                            "label": label,
                            "type": tn or ty,
                            "json": f.get("json_name", ""),
                        }
                    )
                elif f2 == 3 and isinstance(v2, bytes):
                    entry["nested"].append(as_dict(v2, DP).get("name", ""))
                elif f2 == 8 and isinstance(v2, bytes):
                    entry["oneofs"].append(as_dict(v2, OD).get("name", ""))
            fdp["messages"].append(entry)
        elif field == 5 and isinstance(v, bytes):
            en = as_dict(v, EN)
            vals = []
            for f2, _w2, v2 in parse(v):
                if f2 == 2 and isinstance(v2, bytes):
                    ev = as_dict(v2, EV)
                    vals.append(f"{ev.get('name','')}={ev.get('number')}")
            fdp["enums"].append({"name": en.get("name", ""), "values": vals})
    return fdp


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    only = None
    if "--file" in sys.argv:
        only = sys.argv[sys.argv.index("--file") + 1]
    blob = open(path, "rb").read()
    hits = find_descriptors(blob)
    print(f"{path}: {len(blob)} bytes, 命中 {len(hits)} 个 FileDescriptorProto\n")
    result = []
    for off, name in hits:
        if only and name != only:
            continue
        fdp = decode_fdp(blob, off)
        result.append({"offset": hex(off), **fdp})
        print(f"=== {fdp['name']}  (package={fdp['package'] or '-'}, syntax={fdp['syntax'] or '-5'}) @ {hex(off)}")
        for m in fdp["messages"]:
            print(f"    message {m['name']}  ({len(m['fields'])} fields)")
            for f in m["fields"]:
                print(f"        {f['num']:>3}  {f['label']:<8} {f['type']:<28} {f['name']}")
        for e in fdp["enums"]:
            print(f"    enum {e['name']}: " + ", ".join(e["values"][:12]))
        print()
    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False, indent=1)
        print("json ->", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
