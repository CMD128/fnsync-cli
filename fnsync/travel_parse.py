#!/usr/bin/env python3
"""解析 travel 清单：解密 + 极简 protobuf 遍历，抽出 (路径, 大小, mtime)。

实测结构（v0.20.12）：
  顶层 field1 = 根路径字符串
  顶层 field2 = 条目列表（可嵌套）
  条目内： 08 <ctime varint> 10 <mtime varint> 18 <size varint> 22 <path string>
  （与 `_entry()` 的 f1=ctime / f2=mtime / f3=size / f4=path 一致；见 docs/97 §104）
"""
from __future__ import annotations
import struct


def _varint(b, i):
    v = 0; s = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7f) << s; s += 7
        if not c & 0x80:
            return v, i


def decrypt_manifest(key: bytes, blob: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], None)


def parse(buf: bytes) -> list:
    """返回 [{path, size, mtime, mode}]，尽量宽松，解析失败就跳过。"""
    out = []
    _walk(buf, out)
    return out


def _walk(b, out, depth=0):
    if depth > 8:
        return
    i = 0
    n = len(b)
    while i < n:
        try:
            tag, i = _varint(b, i)
        except Exception:
            return
        f, w = tag >> 3, tag & 7
        if w == 0:
            _, i = _varint(b, i)
        elif w == 2:
            ln, i = _varint(b, i)
            if i + ln > n:
                return
            seg = b[i:i + ln]; i += ln
            if _is_entry(seg):
                out.append(_entry(seg))
            else:
                try:
                    seg.decode("utf-8")
                    if "/" in seg.decode("utf-8", "ignore") and not _looks_binary(seg):
                        continue
                except Exception:
                    pass
                _walk(seg, out, depth + 1)
        elif w == 5:
            i += 4
        elif w == 1:
            i += 8
        else:
            return


def _looks_binary(seg):
    try:
        t = seg.decode("utf-8")
        return not all(32 <= ord(c) < 127 for c in t)
    except Exception:
        return True


def _is_entry(seg):
    return len(seg) > 6 and seg[0] == 0x08


def _entry(seg):
    i = 0
    size = mtime = ctime = None
    path = None
    while i < len(seg):
        try:
            tag, i = _varint(seg, i)
        except Exception:
            break
        f, w = tag >> 3, tag & 7
        if w == 0:
            v, i = _varint(seg, i)
            if f == 1: ctime = v
            elif f == 2: mtime = v
            elif f == 3: size = v
        elif w == 2:
            ln, i = _varint(seg, i)
            s = seg[i:i + ln]; i += ln
            if f == 4:
                path = s.decode("utf-8", "ignore")
        else:
            break
    return {"path": path, "size": size, "mtime": mtime, "ctime": ctime}
