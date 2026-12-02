#!/usr/bin/env python3
"""把飞牛同步的 fileTree 索引（sqlite-filetree-*.db）与本地同步目录做差分。

用途：飞牛同步的索引是一份"第三方账本"——它认为 NAS 上应该有哪些文件、多大、什么时间。
拿它跟本机实际文件比对，能找出：
  * 索引有、本机没有 → 要么被删了，要么从没同步下来
  * 本机有、索引没有 → 本机新建但还没被引擎收录
  * 两边都有但 size 不同 → 内容漂移（冲突/半传）

用法:
    tools/index_vs_local.py <filetree.db> <本地根目录> [--limit N] [--prefix 子路径]
"""
import argparse, os, sqlite3, sys

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('db'); ap.add_argument('root')
    ap.add_argument('--limit', type=int, default=20)
    ap.add_argument('--prefix', default='')
    a = ap.parse_args()

    c = sqlite3.connect(f'file:{a.db}?mode=ro', uri=True)
    base = c.execute('select path from nodes where key="."').fetchone()
    if not base:
        print('找不到根节点（key="."）', file=sys.stderr); return 2
    base = base[0]
    remote = {}
    for path, size, is_dir in c.execute('select path,size,is_dir from nodes where is_dir=0'):
        if a.prefix and a.prefix not in path:
            continue
        remote[path[len(base)+1:]] = size
    c.close()

    local = {}
    for dirpath, _dirs, files in os.walk(a.root):
        for f in files:
            full = os.path.join(dirpath, f)
            try:
                local[os.path.relpath(full, a.root)] = os.path.getsize(full)
            except OSError:
                pass

    only_remote = sorted(set(remote) - set(local))
    only_local = sorted(set(local) - set(remote))
    size_diff = [(p, remote[p], local[p]) for p in set(remote) & set(local) if remote[p] != local[p]]

    print(f'索引: {len(remote)} 文件   本地: {len(local)} 文件')
    print(f'\n索引有 / 本机无  ({len(only_remote)})')
    for p in only_remote[:a.limit]: print('  -', p)
    print(f'\n本机有 / 索引无  ({len(only_local)})')
    for p in only_local[:a.limit]: print('  +', p)
    print(f'\n大小不一致  ({len(size_diff)})')
    for p, r, l in size_diff[:a.limit]: print(f'  ! {p}  索引={r} 本地={l}')
    return 0

if __name__ == '__main__':
    sys.exit(main())
