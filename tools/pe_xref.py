#!/usr/bin/env python3
"""在 PE 里找字符串的代码引用（RIP-relative），并反汇编引用点附近。

用途：定位 `x-client` / `x-sign` 这类协议头的构造代码，看清它在调用什么（getrandom / X25519 / HKDF / AES-GCM）。

用法:
    tools/pe_xref.py <exe> --string x-sign [--window 40] [--max 5]
"""

from __future__ import annotations

import argparse
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("--string", required=True)
    ap.add_argument("--window", type=int, default=40)
    ap.add_argument("--max", type=int, default=5)
    a = ap.parse_args()

    pe = pefile.PE(a.exe, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    data = open(a.exe, "rb").read()

    # 1) 找字符串的文件偏移 → VA
    needle = a.string.encode()
    offsets = []
    start = 0
    while len(offsets) < 400:
        i = data.find(needle, start)
        if i < 0:
            break
        offsets.append(i)
        start = i + 1
    if not offsets:
        print("字符串未找到"); return 1

    def off_to_va(off: int) -> int | None:
        for s in pe.sections:
            raw = s.PointerToRawData
            if raw <= off < raw + s.SizeOfRawData:
                return image_base + s.VirtualAddress + (off - raw)
        return None

    targets = {}
    for off in offsets[:40]:
        va = off_to_va(off)
        if va:
            targets[va] = a.string
    print(f"字符串出现 {len(offsets)} 次，可用 VA {len(targets)} 个: " +
          ", ".join(hex(v) for v in list(targets)[:8]))

    # 2) 扫 .text 找 rip-relative 引用
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    hits = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        if not name.startswith(".text"):
            continue
        code = data[s.PointerToRawData: s.PointerToRawData + s.SizeOfRawData]
        base = image_base + s.VirtualAddress
        for insn in md.disasm(code, base):
            for op in insn.operands:
                if op.type == 3 and op.mem.base == 41:  # X86_OP_MEM, RIP
                    tgt = insn.address + insn.size + op.mem.disp
                    if tgt in targets:
                        hits.append(insn.address)
                        break
            if len(hits) >= a.max:
                break
        if len(hits) >= a.max:
            break

    print(f"\n找到 {len(hits)} 处引用: " + ", ".join(hex(h) for h in hits))
    # 3) 反汇编引用点附近
    for h in hits:
        print("\n" + "=" * 80)
        print(f"@{hex(h)} 附近：")
        for s in pe.sections:
            if s.VirtualAddress + image_base <= h < s.VirtualAddress + image_base + s.SizeOfRawData:
                off = h - (s.VirtualAddress + image_base)
                code = data[s.PointerToRawData + off - a.window * 8: s.PointerToRawData + off + a.window * 8]
                base = h - a.window * 8
                for insn in md.disasm(code, base):
                    mark = " <<<" if h - 16 <= insn.address <= h + 16 else ""
                    print(f"  {insn.address:#x}: {insn.mnemonic:8s} {insn.op_str}{mark}")
                break
    return 0


if __name__ == "__main__":
    sys.exit(main())
