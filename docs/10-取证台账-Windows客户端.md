# 飞牛同步 0.2.3 Windows 客户端 —— 第一轮取证台账

> 证据规则：每条结论标 `[观察]`（工具直接输出）/ `[推断]`（由观察演绎）/ `[未知]`。
> 复现命令一律可原样执行，工作目录 `~/Linux_CMD/re/fnos-sync`。

## 0. 交付物身份 `[观察]`

| 项 | 值 |
|---|---|
| 文件 | `fn-sync_0.2.3_x64-setup.exe`（23,661,752 B） |
| SHA-256 | `29f60b4251e202067de3402b1b2df911f163d9b6fa068e5a400815e7bc1c6020` |
| 类型 | `PE32 executable (GUI) ×86, Nullsoft Installer self-extracting archive` |
| NSIS 子类型 | `NSIS-3 Unicode`，`Method=LZMA:23`，`Solid=+` |
| 版本资源 | `FileVersion 0.2.3.0` / `ProductVersion 0.2.3.0` |
| 时间戳 | 2026-08-10（内层 exe）/ 2026-06-17（DLL 组） |

载荷清单（`7z l`）：

| 成员 | 大小 | 角色 `[推断]` |
|---|---|---|
| `fn-sync-client.exe` | 59,955,824 | **主程序**：Rust + Tauri（GUI/托盘/任务编排） |
| `libtrimcon.dll` | 24,286,720 | **传输层**：Go 1.23.9，frp + QUIC/KCP/yamux + P2P |
| `provider.exe` | 273,280 | Windows Cloud Files 提供者（`CfRegisterSyncRoot`/`CfUnregisterSyncRoot`/`cldapi`） |
| `trim_ext.dll` / `trim_menu_ext.dll` | 285,696 / 386,048 | 资源管理器扩展（图标叠加/右键菜单） |
| `FnSyncIdentity.msix` | 159,413 | 稀疏包身份，供 `CfRegisterSyncRoot` 注册占位符 |
| `assets/*.ico` | — | 同步根图标 / 提供者图标 |

## 1. 决定性结论：**它不是 Syncthing，一个字节都不共用** `[观察]`

对 `libtrimcon.dll` 做 Go 符号/模块扫描（`strings -a -n 10 | grep github.com/…`）：

| 依赖 | 命中数 | 用途 |
|---|---|---|
| `github.com/quic-go/quic-go` | 3,440 | QUIC 传输 |
| `github.com/pion/dtls` `pion/stun` | 1,123 / 138 | DTLS、STUN（NAT 打洞） |
| `github.com/xtaci/kcp-go` | 538 | KCP over UDP（弱网可靠传输） |
| `github.com/hashicorp/yamux` | 284 | 流复用 |
| `github.com/klauspost/reedsolomon` | 155 | 里德-所罗门纠删码 |
| `github.com/golang/protobuf` | 47 | 自定义 protobuf 消息 |

对 `syncthing` / `bep` / `blockexchange` / `leveldb` 的命中数**全部为 0**。

→ `[推断]` 飞牛同步的同步协议与 Syncthing 无任何共同点：
传输层是「QUIC/KCP + yamux 多路复用 + STUN 打洞 + 纠删码」的自研栈，
Syncthing 用的是 BEP/TCP-QUIC + BEP 消息 + 自有 LevelDB 索引。
**这从二进制层面证实了之前的判断**：两个引擎共用一个目录永远无法对称，
不存在「改个配置让它们互相兼容」的可能。

## 2. `libtrimcon.dll` 的真实身份：frp 反向隧道 + P2P `[观察]`

用 `tools/proto_scan.py` 在 DLL 里挖到 3 个 `FileDescriptorProto`，其中
`msg.proto`（package `protobuf`, proto3）解出 **24 个消息 + 1 个枚举**，与 **fatedier/frp** 的
`pkg/msg` **逐字段一致**。枚举就是完整的隧道命令表：

```
MessageType = UNKNOWN LOGIN LOGIN_RESP NEW_PROXY NEW_PROXY_RESP CLOSE_PROXY
  NEW_WORK_CONN REQ_WORK_CONN START_WORK_CONN NEW_VISITOR_CONN
  NEW_VISITOR_CONN_RESP PING PONG UDP_PACKET NAT_HOLE_VISITOR NAT_HOLE_CLIENT
  NAT_HOLE_RESP NAT_HOLE_SID NAT_HOLE_REPORT CONTROL_MSG
```

消息：`WrappedMessage, ClientSpec, Login, LoginResp, NewProxy, NewProxyResp, CloseProxy,
NewWorkConn, ReqWorkConn, StartWorkConn, NewVisitorConn, NewVisitorConnResp, Ping, Pong,
UDPPacket, UDPAddr, NatHoleVisitor, NatHoleClient, PortsRange, NatHoleDetectBehavior,
NatHoleResp, NatHoleSid, NatHoleReport, ControlMsg`（完整字段见 `notes/proto-libtrimcon.json`）

> 注意：这张表里**没有任何文件/目录/删除消息**——隧道只负责搬运字节流，
> 文件语义在上层 `sync_sdk::protocol`。所以「协议逆向」要分两层做，别混。

```自有包前缀（Go 符号表）：

```
trimconlib/msg      653 个符号   ← 隧道控制消息
trimconlib/config/v1 265
trimconlib/net       78   trimconlib/io 65   trimconlib/crypto 32
trimconlib/pool      16   trimauth 19
```

→ `[推断]` `trimcon`（trim connect）= 飞牛自家「远程访问 / FN Connect」的 P2P 通道库，
和 fatedier/frp 同源；`fn-sync-client.exe` 复用它作为**同步数据面的承载**。

## 3. 主程序结构：`sync_sdk`（同步内核）+ `trim_sync_client_lib`（Windows 外壳）`[观察]`

Rust 符号里直接读出模块树：

```
sync_sdk::protocol::{downloader, uploader, rename, travel, p2pffi}   ← 线协议动作
sync_sdk::files::{syncfile, fnotify}                                  ← 文件监听 / 单文件同步
sync_sdk::tasks::{task, base_version_store}                            ← 任务循环 + 版本库
sync_sdk::transport::{client, chanel, sync_resolver, speedlimit}       ← 通道/解析/限速
sync_sdk::platform::windows::wincfapi                                  ← 仅 Windows：占位符
trim_sync_client_lib::file_provider::windwos::{placeholder_sync, sync_root_connector}
```

要点：

- **协议动作只有 5 类**：`upload` / `download` / `rename` / `travel`（目录遍历/清单）/ `p2pffi`（走 trimcon 的 P2P 数据面）。
  删除 `[推断]` 不单独存在，落在 `travel` 的清单差集或 `rename` 的变体里 —— 这正是"镜像模式删目标多余文件"的实现位置。
- **版本库** `base_version_store` 就是它自己的索引（等价于 Syncthing 的 LevelDB），
  与文件系统之间没有第三方仲裁 —— 与前面的删除链路完全吻合。
- **Windows 专有部分被隔离在 `platform::windows::wincfapi`**，其余（tasks/protocol/transport）都是跨平台 Rust。
  `[推断]` Linux 客户端的技术障碍主要不在协议，而在"按需同步(占位符)"这一层要换 FUSE。
- 公网 API 只有一个 Tauri 自更新端点：`/api/v1/check-update/com.fn-sync-client/`；
  另有 `/api/v1/fn/con…` 片段（FN Connect 相关）。**服务端同步 API 不在客户端里**——`[推断]` 走隧道内的自有帧。

## 4. 对「怎么跑在 Linux 上」的直接影响 `[推断]`

| 结论 | 依据 |
|---|---|
| 不可能靠 Wine 顺利跑通 | `provider.exe` 依赖 `cldapi`（Cloud Files API，内核态占位符），Wine 无该实现；`FnSyncIdentity.msix` 需稀疏包注册 |
| 抄 Syncthing 改不出飞牛客户端 | 传输层完全不同（frp/QUIC/KCP/yamux vs BEP） |
| **最省力的路是拿 NAS 的 `sync_server`** | 同一产品的 **Linux ELF** 版本已在 NAS 上跑（`trim.sync_server v0.20.12`，pid 1744、uid 0、RSS ~370 MB）；它是 Go（`trimconlib` 同族）→ 拉包后在隔离容器里跑，等于白送一个协议实现端 |
| 自研要抄的最小集 | `sync_sdk::protocol` 的 5 个动作 + `tasks::base_version_store` 的索引语义 + `transport::chanel` 的帧格式 |

## 5. 下一轮命令（拿到 `.fpk` 或 Linux 端二进制后）

```bash
# 1) 已可跑的：schema 扫描（本轮已用）
python3 tools/proto_scan.py extract/libtrimcon.dll --json notes/proto-libtrimcon.json

# 2) 拿到 sync_server 的 Linux ELF 后
file sync_server && strings -a -n 10 sync_server | grep -oE 'sync_sdk::[A-Za-z0-9_:]+' | sort -u
python3 tools/proto_scan.py sync_server            # 挖 .proto 描述符
ss -ltnp | grep sync_server                        # 它对内监听什么端口

# 3) 隔离运行（断网 + 独立 volume + 只读挂载一份测试目录）
docker run --rm -it --network none -v /tmp/fnsync-lab:/data --entrypoint /bin/sh IMAGE
```

## 6. 复现清单

```bash
cd ~/Linux_CMD/re/fnos-sync
sha256sum bin/fn-sync_0.2.3_x64-setup.exe
7z l bin/fn-sync_0.2.3_x64-setup.exe
7z x -oextract -y bin/fn-sync_0.2.3_x64-setup.exe
file extract/*.exe extract/*.dll
strings -a -n 10 extract/libtrimcon.dll | grep -oE 'github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' | sort | uniq -c | sort -rn
python3 tools/proto_scan.py extract/libtrimcon.dll
strings -a -n 12 extract/fn-sync-client.exe | grep -oE 'sync_sdk::[A-Za-z0-9_:]+' | sort -u
```
