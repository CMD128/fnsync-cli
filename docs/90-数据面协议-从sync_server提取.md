# 数据面协议：从 `sync_server`（Linux 参考实现）提取

> 2026-11-26 23:28，VM106 上装好飞牛同步，我把 Linux 侧二进制取回来了：
> `/usr/local/apps/@appcenter/trim.sync_server/sync_server`
> 11,367,992 B，`ELF 64-bit PIE x86-64, stripped`，`sha256:24b29fa0…`，自报 **`Sync server version: 0.20.12`**。
> 工具链 **Rust**（`rustc` 45 处、`tokio` 100 处）——和 Windows 客户端里的 `sync_sdk` 同一套代码。

## 1. 传输层：WebSocket + 自定义帧 + 一堆 `x-*` 头

```
连接路径     /sync/comm            （ws action，另见 "unknown comm action"）
帧格式       x-ws-wire-format      取值含 JsonV1 / 新版二进制（"SyncVersion"）
             "unknown websocket wire format header: …, fallback to json-v1"
兼容性       legacy JSON-v1 仍被接受；team 路径要求 client > 0.20.8
```

协议头（从字符串里逐个抽出来的，全部 `[观察]`）：

| 头 | 用途 |
|---|---|
| `x-comm-action` | **动作名**（下面 §3 的表） |
| `x-sign` / `x-session` / `x-sessionid` | 请求签名、会话票据 |
| `x-client` / `x-uid` | 客户端版本、用户 uid |
| `x-server-version` / `x-server-settings` | 服务端版本与开关 |
| `x-base-version` / `x-sync-base-version` | 客户端基线版本（冲突判定用） |
| `x-sync-content-version` | 内容版本（改名/双写判定） |
| `x-file` / `x-watch-root` / `x-ops-hash` | 目标文件、监听根、操作指纹 |
| `x-src` / `x-dst` | 改名源/目标 |
| `x-offset` / `x-content-offset` / `x-bodylen` / `x-origin-len` / `x-content-len` | 分块与断点续传 |
| `x-checksum` / `x-diffmd5` / `x-diffmd5range` | 校验、delta 校验 |
| `x-fmtime` / `x-fctime` | 文件时间（用于"无变化"判定） |
| `x-need-rsync` | **是否需要 rsync 式增量** |
| `x-travel-type` / `x-sync-mode` / `x-check-acl` | 遍历类型、同步模式、ACL 检查开关 |
| `x-dotfile` / `x-excl` | dotfile / 排除标记 |
| `x-path-generation` / `x-conflict-detail` | 路径代次（防"过期上传写错路径"）、冲突详情 |

## 2. 会话建立：ECDH + 带时间戳/随机数的签名

```
failed to exchange client pub key        client pub key header
key exchange failed / key exchange completed successfully
failed to decrypt client pub key header  no ecdh ctx
failed to encrypt travel data            server send_action: no ecdh ctx
missing timestamp in sign query          missing nonce in sign query
invalid sign hex                         signature expired: now=…, timeout=…
duplicate nonce                          establish too frequently
```

`[观察]` 结论：握手先交换 **ECDH 公钥**，之后业务帧用派生密钥加密（`travel` 结果也要加密）；
请求签名 = 对 query 做 HMAC，**必带 timestamp + nonce**，服务端做防重放（nonce 去重 + 过期窗口 +
"建立太频繁"限流）。这解释了 Windows 客户端里那个 `isHmacSha256Params` 开关。

## 3. 动作表（`x-comm-action` 的全部取值）

从 `server/src/proto/action.rs`、`main.rs` 的日志串里逐个读出：

| 动作 | 作用 | 关键串 |
|---|---|---|
| `travel` | 遍历/清单（**删除的唯一入口**） | `travel result size:` / `reject travel result with invalid UTF-8 path` / `travel acl denied` |
| `gendiff` | 生成增量块列表 | `diff len:` / `open new diffile` |
| `gensign` | 生成/比较签名（分块 MD5） | `client md5: , server md5: , diff md5 don't match` |
| `upload` | 上传（支持断点续传） | `client requested resume offset but server temp file is absent` |
| `apply` | 落盘 | `inner_apply` / `apply(nochange)` / `apply(rsync)` / `apply file use rsync` |
| `delete` | 删除 | `path escape detected during delete` / `skip recursive delete due to ACL deny` |
| `rename` | 改名 | `x-src` / `x-dst` / `bump rename path generation` |
| `gendir` | 建目录 | `current gen dir` / `Failed to insert dir into FileTree` |
| `check`（pre_upload_check） | 上传前检查（空间/配额/ACL） | `exceed quota limited` / `trim_get_quota return none` |
| `ping` | 心跳 | `ping send_action` |
| `add watch` / `remove watch` | 建立/移除目录监听 | `add watch: , reqid: , rules:` |
| `filter rule change` | 过滤规则变更 | `FilterRuleChange` |
| `refresh_token` | 刷新会话 | `refresh token: … result:` |

对应 Windows 客户端的 `sync_sdk::protocol::{uploader, downloader, rename, travel, p2pffi}` —— **一一对上**，
`downloader` 在服务端就是 `gensign`+`upload`（由服务端要块、客户端给块）。

## 4. 校验与增量

- **MD5**：`SyncFile::partial_md5_async`、`client md5: … server md5: … diff md5 don't match`
  → 分块校验用 MD5（不是 blake3/sha256）。
- **rsync 式 delta**：`x-need-rsync`、`open new diffile`、`apply(rsync)`、`diff len:`、`x-diffmd5range`
  → 同文件只传差异块，这点比 Syncthing 更省流量（Syncthing 是固定块复用）。
- 断点续传：`client requested resume offset N but server temp file is absent`
  → 服务端保留临时文件，靠 `x-offset`+`tempfile_resume_checksum` 续。

## 5. 版本与冲突（这是删档问题的关键面）

- 版本存 **xattr**：`user.sync.ver`（版本）、`user.sync.last_connid`（最后写入的连接 id）；
  `xattr` 读失败/写失败都有专门日志 → `[观察]` 版本是**文件系统级**的，不在 DB 里。
- 冲突判定串（原文）：

```
base version conflict: base_version=
BaseVersionCheckFailed
server content version is newer and was last written by another connection
  client_content_version=…, server_content_version=…, client_version=…, server_version=…,
  current_connid=…, file_connid=…, checksum_eq=…, client_file_size=…, server_file_size=…
client has no base version and content checksum differs from server
client recreated the file, but server file belongs to another connection
same connid with recreated file, allow rebase upload
server file is newer and was last written by another connection
```

`x-conflict-detail` / `x-sync-content-version` 会把冲突细节回给客户端。
→ `[推断]` 「connid」是"哪条连接/哪台客户端写的"标记：**同一文件被另一条连接改过 → 拒绝覆盖并要求 rebase**。
这套机制正是"双向同步不互相踩"的基础，也说明**删除必须经 `travel` 的清单差分**，而非直接下发 unlink。

## 6. 服务端状态：SQLite FileTree + inotify 混合监听

```
sync_server::caching::foyertree::backend::FileTree::{open, insert_scan_batch, insert_pending_nodes,
    remove_stale_entries, rename_subtree, delete_subtrees, get_by_key, vacuum_blocking}
字典序: FileNode { key, path, parent_key, size, mtime, ctime, is_dir, version, dev, ino }
```

—— 就是我们之前从 NAS 抓到的 `sqlite-filetree-<task>.db`（`docs/60`）。方法名直接给出维护语义：
**批量插入扫描结果、删除陈旧条目、子树改名、子树删除、定期 vacuum**。

监听：`fileop::fwatch`（inotify）+ `fileop::fpoller`（轮询兜底）+ `state::filestat_hybrid`
（`WatchRootIdentity(dev,ino)`、`SelfEventFingerprint` 去自触发、`inotify buffer overflow → recovery scan`）。

## 7. ACL 与配额（fnOS 平台耦合点）

- 链接 fnOS 私有库：`libtrimacl.so`（POSIX ACL 扩展）、`libnperm.so`、`libquota.so`、`libndev.so`
- `check_team_acl_permission`、`travel acl denied`、`x-check-acl`
- **team 路径要求客户端 > 0.20.8 且支持 ACL**，否则拒绝（`legacy JSON-v1 access is not allowed`）
- 上传前查配额：`exceed quota limited: … > remain: … not space limit`

## 8. 本地控制面（给 fnOS 的 Web UI 用）

```
/var/run/trim_sync_server.sock        ← UDS，UI 通过它建任务/查状态
/usr/trim/etc/version, /usr/trim/etc/machine_id
/usr/trim/lib/*.so（trimacl/quota/nperm/ndev）
```

`[推断]` 任务 CRUD 走这条 UDS，**不在** `/sync/comm` 的数据面里。这意味着：
我们可以在实验机上直接用 UDS 建任务/读状态，不必点 GUI。

## 9. 对 Linux 客户端的意义

| 结论 | 依据 |
|---|---|
| 协议可完全复现 | 动作表 + 头名 + 校验算法 + 冲突判定串全部拿到 |
| 不必逆向 Windows 客户端 | 服务端就是同一套 `sync_sdk` 的另一半 |
| 最小可行客户端 | WebSocket 连 `/sync/comm` → ECDH 握手 → `travel` 拉清单 → `gendiff/gensign` 取块 → `apply` 落盘 |
| 与 Syncthing 无任何交集 | 再次确认：BEP vs 这套 `x-*` 头 + MD5 + rsync |

## 10. 下一步（按顺序）

1. 在 VM106 上用 UDS 驱动 `sync_server` 建一个 `/vol1/lab` 任务，然后再抓 `ws` 帧（两端都在手上）。
2. 用 Python 写一个最小 ws 客户端，先只做 `travel`（拿清单 JSON），把 wire format 的 `JsonV1` 结构打印出来。
3. 再补 `gensign/apply`，跑通"下载一个文件"。
4. 最后接 FUSE/普通目录监听，做双向。

## 11. 复现

```bash
scp cmd128@192.168.1.10:/usr/local/apps/@appcenter/trim.sync_server/sync_server artifacts/nas-sync-server/
file artifacts/nas-sync-server/sync_server
strings -a -n 8 artifacts/nas-sync-server/sync_server | grep -oE 'x-[a-z0-9-]{3,24}' | sort -u
strings -a -n 8 artifacts/nas-sync-server/sync_server | grep -E 'server/src/proto/action\.rs' | head
python3 tools/proto_scan.py artifacts/nas-sync-server/sync_server      # 0 命中 → 不是 protobuf
```
