# 控制面协议：JSON-RPC over 隧道（含 errno 表与 reqid 规则）

> 这层的证据全部来自客户端前端 bundle（`notes/tauri-index.js`，从 `fn-sync-client.exe` 里 carve 出的 2.95 MB）
> 与嵌入的 locale/errno 表，属 `[静态]`；`[待证]` 的部分留给抓包矩阵。

## 1. 三次调用就看清了形态

前端发消息只有两个入口（Tauri 命令）：

```js
sendMessageFromConnectionId(connectionId, message, isHmacSha256Params)
sendMessageFromTempConn(address, connType, message, reqid)   // 未登录时先连临时连接
```

而 `message` 是**普通 JSON 对象**：

```js
{ req: "file.ls", reqid: genReqId(), path: "vol3/1000/..." }
{ req: "file.mkdir",            reqid: genReqId(), path }
{ req: "stor.getUserStorage",   reqid: genReqId(), storInfo: true, spaceInfo: true, quotaInfo: true }
{ req: "appcgi.sysinfo.getMachineId" }
{ req: "appcgi.sysinfo.getTrimVersion" }
{ req: "file.lsDir" } / { req: "file.team.lsDir" }
```

要点：

- **协议不是 protobuf**，是 `{req, reqid, ...}` 的 JSON 帧；protobuf 只用在 `libtrimcon` 的隧道控制面（frp 同族）。
- `isHmacSha256Params` 是布尔开关：**参数带 HMAC-SHA256 签名**（238 处 `!0` / 162 处 `!1`，按接口敏感度切换）。
  `[待证]` 签名串怎么拼（多半是 `reqid + params` 或 canonical JSON）。
- 未登录时走 `sendMessageFromTempConn`，登录后升级到 `sendMessageFromConnectionId`（connectionId = 账号/连接句柄）。
- 路径是**相对卷路径**：`vol{3|4}/1000/...`（前端 `getStorRootPath` 拼 `/vol{Ce}/{ye}/{xe}`，`@team` 是团队目录占位）。

## 2. `reqid` 生成规则 `[静态]`

```js
const t  = Math.floor(Date.now()/1000).toString(16).padStart(8,"0")
const id = dataProxy.id.toString(16).padStart(4,"0")
reqid = t + dataProxy.backId + id
```

即 **8 位十六进制秒级时间戳 + backId + 4 位十六进制自增 id**。
`[推断]` 服务端用它做幂等与乱序去重，`backId` 用来区分"同一账号的多条连接"。

## 3. 已知方法（RPC 命名空间）

| 命名空间 | 已见方法 | 用途 |
|---|---|---|
| `file.` | `ls`、`lsDir`、`team.lsDir`、`mkdir` | 文件浏览/建目录（客户端"选择 NAS 路径"就用这几个） |
| `stor.` | `getUserStorage` | 卷/容量/配额 |
| `appcgi.sysinfo.` | `getMachineId`、`getTrimVersion` | 设备标识、系统版本 |

`[推断]` 同步任务的实际数据面不在 `file.*` 里——前端只用 `invoke("add_task"/"update_task"/…)` 交给 Rust，
同步引擎自己跟对端通信（`sync_sdk::protocol::*`）。**抓包目标就是这部分。**

## 4. errno 表（43 条，`notes/errno.json` 全量）

| 码 | 含义 |
|---|---|
| 4096 | 系统内部错误 |
| 4097 | 系统繁忙 |
| 4098 | 内存不足 |
| 4099 | 磁盘空间不足 |
| **4100** | **文件或目录不存在** |
| 4101 | 文件名/路径非法 |
| 4102 | 文件或目录已存在 |
| 4103 | 存储空间不存在或未挂载 |
| 4104 | 文件名/路径过长 |
| 4105 | 目标路径是目录 |
| 4112 | 目标路径不是目录 |
| 4121 | 只读文件系统 |
| 4128 | I/O 错误 |
| 4208 | 数据库读写错误 |
| 4224 | **未登录**（前端把它翻成"账号异常"，`file.mkdir` 遇到它就提示 Account Error） |
| 4352 | 权限不足 |
| 4386 | 可用容量不足 |
| 8192 | 参数错误 |
| 327xxx | 分享/权限相关（`pathAlreadyShared`、`shareNameExists`、`remoteDirExists` …） |

**顺带纠正一个此前的判断**：`trim-cli file ls /vol4/@appdata/trim.sync_server` 报的 `errno 4100`
= **"文件或目录不存在"**，不是权限拒绝。也就是说 `trim.sync_server` 作为 `installType=root`
的应用，其数据**根本不在 `/vol4/@appdata`**——这也解释了为什么在 `@appcenter`/`@appmeta`/`@apptemp`
里都翻不到它的载荷。

## 5. 三种同步模式的权威语义（嵌入 locale 原文）

| 模式 | 英文原文 | 含义 |
|---|---|---|
| `sync.mode.twoWay` | "When files are modified on either side, the changes are synced to the other side in real time" | 双向实时 |
| `sync.mode.downloadOnly` | "Only NAS data is synced to the computer. **Files deleted on the NAS will be kept on the computer**" | 仅下载，**NAS 删了本地保留** |
| `sync.mode.uploadOnly` | "Only computer data is synced to the NAS. **Files deleted on the computer will be kept on the NAS**" | 仅上传，**本机删了 NAS 保留** |

→ **两种单向模式都不传播删除**。这与 `docs/50` 的证据一致（索引里文件还在、`.stversions` 无归档），
彻底否掉"镜像模式删档"的推断。

`[待证]` 双向模式下删除是否传播、冲突如何裁决（locale 里没写，只能实验）。

## 6. 客户端侧的存储

- 二进制里 `rocksdb.*` 出现 370 次（`rocksdb.external_sst_file.version`、
  `rocksdb.file.read.verify.file.checksums.micros` …）→ **当前版本的 `base_version_store` 是 RocksDB**。
- 树里那个 `JNU/.sync_temp_dir/state/base_versions.sqlite`（35,838 行，10 月旧任务
  `D:/Sync/JNU -> /vol3/1000/CMD/JNU`）是**旧版/另一组件的遗留**，schema 仍有参考价值（见 `docs/60`）。

## 7. 抓包时优先确认的 5 件事

1. 第一条帧是不是 JSON？有没有 `"req"` 字段？还是二进制（若走 `p2pffi` 则可能是自定义帧）。
2. `isHmacSha256Params=true` 的请求里，`reqid` 与参数如何参与 HMAC（键是什么、签名放哪个字段）。
3. 任务建立时有没有 `sync.task.*` 这类未在前端出现的方法。
4. 双向模式下删一个文件，对端收到的是显式 `delete` 还是"清单里没有"。
5. 分块上传的块大小与 `file_checksum` 算法（对应 `sync_sdk::files::syncfile`）。
