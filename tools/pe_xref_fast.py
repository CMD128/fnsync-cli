#!/usr/bin/env python3
"""快速定位 PE 中「字符串 → 代码引用」：先用 numpy 向量化粗筛 rip-relative disp32，再定点反汇编。

比逐条 capstone 全量反汇编快 3 个数量级（60 MB 的 .text 从分钟级降到秒级）。

用法:
    tools/pe_xref_fast.py <exe> --string x-ws-wire-format [--window 32] [--max 6]
    tools/pe_xref_fast.py <exe> --string x-sign --string x-client      # 多个字符串一起
"""

from __future__ import annotations

import argparse
import sys

import numpy as np
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

# lea/mov r64, [rip+disp32] 的 modrm（mod=00, rm=101）
RIP_MODRM = {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("--string", action="append", required=True)
    ap.add_argument("--window", type=int, default=32)
    ap.add_argument("--max", type=int, default=6)
    a = ap.parse_args()

    pe = pefile.PE(a.exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    data = open(a.exe, "rb").read()

    def off_to_va(off: int):
        for s in pe.sections:
            if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
                return base + s.VirtualAddress + (off - s.PointerToRawData)
        return None

    targets: dict[int, str] = {}
    for needle in a.string:
        n = needle.encode()
        start = 0
        cnt = 0
        while cnt < 60:
            i = data.find(n, start)
            if i < 0:
                break
            va = off_to_va(i)
            if va:
                targets[va] = needle
            start = i + 1
            cnt += 1
    if not targets:
        print("字符串未找到")
        return 1
    print("字符串 VA: " + ", ".join(f"{k:x}({v})" for k, v in list(targets.items())[:6]))

    text = None
    for s in pe.sections:
        if s.Name.rstrip(b"\x00").decode("latin1").startswith(".text"):
            text = s
            break
    if text is None:
        print("没有 .text")
        return 1

    code = np.frombuffer(data[text.PointerToRawData: text.PointerToRawData + text.SizeOfRawData], dtype=np.uint8)
    text_va = base + text.VirtualAddress
    # 每个偏移处 4 字节的 int32（重叠窗口）
    disp = np.lib.stride_tricks.sliding_window_view(code, 4).view("<i4").ravel()
    offs = np.arange(len(disp), dtype=np.int64)

    hits: list[tuple[int, str, int]] = []  # (va, needle, insn_start_va)
    for va, needle in targets.items():
        want = va - (text_va + offs + 4)
        mask = disp == want.astype("<i4")
        idx = np.nonzero(mask)[0]
        for i in idx[:40]:
            # 往前 2~4 字节找指令头（lea/mov rip）
            for back in (2, 3, 4, 7):
                j = i - back
                if j < 0:
                    continue
                b0 = code[j]
                if b0 in (0x48, 0x4C) and code[j + 1] in (0x8D, 0x8B) and code[j + 2] in RIP_MODRM:
                    hits.append((text_va + i, needle, text_va + j))
                    break
    print(f"命中 {len(hits)} 处")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    seen = set()
    shown = 0
    for _disp_va, needle, insn_va in hits:
        if insn_va in seen:
            continue
        seen.add(insn_va)
        if shown >= a.max:
            break
        shown += 1
        off = insn_va - text_va
        lo = max(0, off - a.window * 8)
        hi = min(len(code), off + a.window * 8)
        blob = bytes(code[lo:hi])
        print("\n" + "=" * 88)
        print(f"[{needle}] 引用点 {insn_va:#x}")
        for insn in md.disasm(blob, text_va + lo):
            mark = "  <<<" if insn_va - 8 <= insn.address <= insn_va + 8 else ""
            print(f"  {insn.address:#x}: {insn.mnemonic:8s} {insn.op_str}{mark}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
