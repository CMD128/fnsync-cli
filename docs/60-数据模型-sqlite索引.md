# 数据模型：飞牛同步到底怎么记"文件是什么"

> 两套 sqlite 分别是服务端索引和客户端基线库。读完这两张表，`sync_sdk` 的同步模型基本可复原。

## 1. 服务端索引 `sqlite-filetree-<taskid>.db`

NAS `/vol4/@sync/db/`，一个任务一份，表只有一张：

```sql
CREATE TABLE nodes (
  key, path, parent_key, size, mtime, ctime, is_dir, version, dev, ino
)
```

| 列 | 实测含义 |
|---|---|
| `key` | 相对路径；根节点固定为 `.` |
| `path` | **绝对路径**（`/vol4/1000/JNU/A_Studio/...`） |
| `parent_key` | 父目录的相对路径（用于按目录遍历） |
| `size` `mtime` | 文件事实 |
| `ctime` | 记为索引时间（不可靠，根节点停在很早的日期） |
| `is_dir` | 0/1 |
| `version` | **秒级 Unix 时间戳**，0 = 从未写过版本 |
| `dev` `ino` | 设备号与 inode —— **用来判断"同一个文件"是否被替换**（inode 变了 = 换过文件） |

**没有 deleted 列**。删除 = 删行。判断一个路径"引擎认不认为它存在"，就是查这行在不在。

实测三棵树：`JNU` 58,358 节点 / `A_CMD128` 86,554 / `Cut` 4,235。

## 2. 客户端基线库 `base_versions.sqlite`

在 `JNU/.sync_temp_dir/state/`（Windows 客户端自己落的，随同步树一起传过来了）：

```sql
CREATE TABLE file_base_versions (
  local_root, remote_root,
  local_path, remote_path,
  server_version, content_version,
  local_size, local_mtime, updated_at
);
CREATE TABLE store_meta (key, value);
```

样例（旧任务 `D:/Sync/JNU -> /vol3/1000/CMD/JNU`，35,838 行，10 月遗留）：

```
local_path   D:/Sync/JNU/A_Studio/openim/AGENTS.md
remote_path  /vol3/1000/CMD/JNU/A_Studio/openim/AGENTS.md
server_version=1791975245  content_version=1786978299  size=4422
```

**推论 `[推断]`**：

- `server_version` 与服务端 `nodes.version` 同源 —— 同一个秒级时间戳。
  版本是"时间"而不是向量/计数器，所以冲突裁决极可能是"时间大者赢"，
  这也是批量删除能一口气打出 `1795621020` 的原因。
- `content_version` 是内容侧的版本（改名/移动可复用），与 `server_version` 分离
  —— 对应到 Rust 符号里的 `sync_sdk::protocol::rename`（改名不必重传内容）。
- 没有 `deleted` 标记 → 删除在客户端表现为"本地删行 + 记一次 `travel` 差分"，
  这也意味着**一旦服务端索引里没有某行，客户端下次 `travel` 就会认为"对端没有这个文件"**。
  这对我们排查删档很关键（见 `docs/50-删档归因-修正.md`）。

## 3. 拿它做第三方审计

`tools/index_vs_local.py` 把任意一份 `sqlite-filetree-*.db` 与本地目录做三方差分：

```bash
# JNU 树：索引 vs 本机
python3 tools/index_vs_local.py \
  artifacts/nas-sync-db/sqlite-filetree-2371027641065005925.db \
  ~/Sync-local/JNU --prefix 'A_Studio/openim' --limit 15
```

输出三段：`索引有/本机无`、`本机有/索引无`、`大小不一致`。

实测（2026-11-26 20:40）：

| 指标 | 值 |
|---|---|
| 索引文件数 | 28,944 |
| 本机文件数 | 74,276 |
| 索引有 / 本机无 | 5,388（绝大多数是 `.stversions/*` 归档，正常） |
| 本机有 / 索引无 | 50,720（**索引严重滞后**：大量 `.git`、`node_modules`、`.dsh-file-attachment` 未被收录） |
| 大小不一致 | 34（基本都是 `__pycache__/*.pyc` 与 `node_modules/.bin/*` 的 shim 差异，无害） |

结论：**这份索引只能当"部分账本"用**，不能当全量真相——它明显没有收录全部文件
（推测任务只同步了某个子集，或有 `filter` 规则；客户端里确有
`get_filter_rule_by_task_id` / `save_folder_filter_paths` 这类命令）。

## 4. 对实现的意义

1. 我们要给 Linux 端做的索引，**列就这 10 个**，不必发明新模型。
2. `dev+ino` 的存在说明引擎能识别"同路径换文件"，Linux 端用 `st_ino` 足矣。
3. 版本=时间戳，那么"同一秒内的两次修改"是天然盲区；实现时要么按服务端为准，
   要么加一个本地递增位（但要与对端兼容，先观察）。
4. `travel` 的差分是删除的唯一入口 → **抓包只看 travel 的请求/响应就能判定删除语义**，
   不必逆向全部协议。
