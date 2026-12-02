#!/usr/bin/env python3
"""续传算法与决策逻辑的回归测试（离线，不碰 NAS）。

跑：
    python3 lab/oracle/test_resume.py

覆盖三块：
  1. resume_checksum 的取值 —— 对 samples.jsonl 里 3 个实测样本；
  2. probe_offsets 的向下试探；
  3. Session._resolve_resume 的四种判定 —— 用假 Session 顶替网络请求；
  4. progress 进度表 —— GUI 进度条读的就是它。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from fnsync import core as lnxsync  # noqa: E402
from fnsync import progress, sign    # noqa: E402

FAIL = []


def check(name, got, want):
    ok = got == want
    print(f"{'PASS' if ok else 'FAIL'}  {name}: got={got!r} want={want!r}")
    if not ok:
        FAIL.append(name)


def check_true(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}{(' — ' + detail) if detail else ''}")
    if not cond:
        FAIL.append(name)


# ---------------------------------------------------------------- 1. 算法样本
def test_samples():
    big = open(os.path.join(HERE, "oracle-cut.bin"), "rb").read()
    pat = (bytes(range(256)) * 1200)[:120000]
    for line in open(os.path.join(HERE, "samples.jsonl")):
        s = json.loads(line)
        content = big if s.get("file") == "oracle-cut.bin" else pat
        check(f"resume_checksum offset={s['offset']}",
              sign.resume_checksum(content, s["offset"]), s["checksum"])


# ------------------------------------------------------- 2. 向下试探（只做诊断）
def test_probe():
    content = bytes(range(256)) * 80          # 20480B
    got = list(sign.probe_offsets(content, 16384, 4096, 3))
    check("probe_offsets 步长与个数", [k for k, _ in got], [12288, 8192, 4096])
    for k, ck in got:
        check(f"probe_offsets 校验 k={k}", ck, sign.resume_checksum(content, k))
    check("probe_offsets 到 0 就不再生", list(sign.probe_offsets(content, 4096, 4096, 3)), [])


# --------------------------------------------------- 3. _resolve_resume 四类判定
class Fake(lnxsync.Session):
    """把 GET /sync/upload 换成预置的应答序列。"""

    def __init__(self, replies):
        super().__init__("127.0.0.1", b"k" * 32, "tok", "1", "/vol1/1000/SyncLab")
        self.replies = list(replies)
        self.calls = 0

    def resume_info(self, path):
        self.calls += 1
        return self.replies.pop(0) if self.replies else (0, "")

    def _no_sleep(self):        # 轮询间隔在测试里不要真的等
        pass


def _fast(fn):
    """把 time.sleep 换成空转，测试不要 0.4s 的等待。"""
    real = lnxsync.time.sleep
    lnxsync.time.sleep = lambda *_a, **_k: None
    try:
        return fn()
    finally:
        lnxsync.time.sleep = real


def test_resolve():
    content = bytes(range(256)) * 80           # 20480B

    def case_new():
        d = Fake([(0, "")])
        return d, d._resolve_resume("/p", content)

    def case_resume(off):
        tail = sign.resume_checksum(content, off)
        d = Fake([(off, tail)])
        return d, d._resolve_resume("/p", content)

    def case_stale():
        d = Fake([(4096, "0" * 32), (4096, "0" * 32), (4096, "0" * 32)])
        return d, d._resolve_resume("/p", content)

    def case_settle():
        off = 8192
        tail = sign.resume_checksum(content, off)
        # 第一次 temp 还在落盘（md5 是旧的），第二次才对
        d = Fake([(4096, "1" * 32), (off, tail)])
        return d, d._resolve_resume("/p", content)

    def case_longer():
        d = Fake([(999999, "2" * 32)])
        return d, d._resolve_resume("/p", content)

    d, r = _fast(case_new)
    check("无 temp -> 整传", r, (0, "", "new"))

    off = 12288
    d, r = _fast(lambda: case_resume(off))
    check("尾巴对上 -> 续传 offset", (r[0], r[1]), (off, sign.resume_checksum(content, off)))
    check("尾巴对上 -> note", r[2], "resume")

    d, r = _fast(case_stale)
    check("对不上 -> 整传 offset", r[0], 0)
    check_true("对不上 -> note 说 stale", r[2].startswith("stale"), r[2])
    check_true("对不上 -> 轮询了 SETTLE_TRIES 次", d.calls == 3, f"calls={d.calls}")

    d, r = _fast(case_settle)
    check("temp 落盘后追上 -> 续传", (r[0], r[2]), (8192, "resume"))

    d, r = _fast(case_longer)
    check("temp 比本地长 -> 整传", (r[0], r[2].split(":")[0]), (0, "stale"))


# ------------------------------------------------------------------ 4. 进度表
def test_progress():
    progress.begin("t1", total_files=2, total_bytes=1000, phase="apply")
    progress.file_start("t1", "a.bin", 400)
    progress.bytes_done("t1", 200, 400)
    s = progress.snapshot("t1")
    check("进度条 50%", s["percent"], 50.0)
    check("进度条 active", s["active"], True)
    progress.bytes_done("t1", 300, 400, offset=100)
    s = progress.snapshot("t1")
    check("续传标记", s["resumed"], True)
    check("续传 offset", s["offset"], 100)
    progress.file_done("t1", "a.bin", 400)
    progress.file_start("t1", "b.bin", 600)
    progress.bytes_done("t1", 300, 600)
    s = progress.snapshot("t1")
    check("第二个文件 50%", s["percent"], 50.0)
    check("整轮字节进度", s["bytes_done"], 400)
    progress.finish("t1", True, "完成")
    s = progress.snapshot("t1")
    check("结束后 active", s["active"], False)
    check("结束后 phase", s["phase"], "done")
    check("未知任务返回 None", progress.snapshot("nope"), None)


# ------------------------------------------------- 5. 上传头部：offset=0 不带校验
def test_header_rules():
    """offset=0 的整传不带 x-checksum；offset>0 必须带（实测服务端两者都收，
    但校验值只在续传时才有意义，整传带上等于多说一句废话）。"""
    src = open(os.path.join(ROOT, "fnsync", "core.py")).read()
    check_true("offset>0 才发 x-checksum", 'if offset > 0 and checksum:' in src)
    check_true("x-bodylen 用本次请求体长度", '"x-bodylen": str(body_len)' in src)
    check_true("续传走 GET /sync/upload", 'self.call("upload", "GET"' in src)
    check_true("断线后指数退避", "BACKOFF_BASE * (2 ** (attempt - 1))" in src)


if __name__ == "__main__":
    test_samples()
    test_probe()
    test_resolve()
    test_progress()
    test_header_rules()
    print()
    if FAIL:
        print(f"FAILED {len(FAIL)}: {FAIL}")
        sys.exit(1)
    print("全部通过")
