# 取证方法：静态 + 动态 oracle（两条腿走路）

静态只到"模块与字符串"就到顶了 —— 一个 60 MB 的 Rust 二进制，没有符号表、没有 disassembler
在手，继续硬啃性价比很低。真正低成本的路是**让 Windows 客户端当 oracle**：跑起来、旁路抓包、
逐项做对照实验，把协议当成黑盒行为来测绘。

## 1. 静态（已完成，可复跑）

```bash
cd ~/fnsync-cli
sha256sum artifacts/win-0.2.3/fn-sync_0.2.3_x64-setup.exe
7z l  artifacts/win-0.2.3/fn-sync_0.2.3_x64-setup.exe
python3 tools/proto_scan.py artifacts/win-0.2.3/extract/libtrimcon.dll --json notes/proto-libtrimcon.json
strings -a -n 12 artifacts/win-0.2.3/extract/fn-sync-client.exe | grep -oE 'sync_sdk::[A-Za-z0-9_:]+' | sort -u
```

产物：`notes/proto-libtrimcon.json`（隧道层 24 消息 / 20 命令）、`docs/10-取证台账-Windows客户端.md`。

尚未做、值得补的静态项：

- Tauri 前端资产（`assets/index-j0OzAfN8.js`）是压缩存放的，carve 出来能看到全部 `invoke()` 命令名
  —— 这是"Rust 侧能力清单"的最快来源。需要 brotli 解压（本机无 `brotli` 模块，`pip install brotli` 或
  用 `node -e` 的 `zlib.brotliDecompressSync`）。
- `file_checksum_func_name` 附近区域反查算法名（`xxh3` / `blake3` / `sha256`）。

## 2. 动态 oracle（下一步重点）

### 2.1 环境

| 角色 | 位置 | 说明 |
|---|---|---|
| 客户端 | PVE 上的 Windows VM（win10ltsc，VM110 已有镜像） | 装 `fn-sync_0.2.3_x64-setup.exe`，登录 NAS |
| 服务端 | NAS `DEMO-NAS`（`trim.sync_server` v0.20.12） | 生产实例，**只旁路观察，不改配置** |
| 抓包点 | PVE 宿主 `ssh root@192.168.1.1` → `tcpdump -i vmbr*` | 拿到 Windows↔NAS 全流量 |
| 实验目录 | `/vol4/1000/FNSYNC_LAB`（NAS 上新建） | 只对这一个目录建任务，隔离风险 |

### 2.2 起抓

```bash
# PVE 宿主上，只抓 VM 与 NAS 之间
ssh root@192.168.1.1 'tcpdump -i vmbr0 -w /tmp/fnsync.pcap "host NAS_IP and not port 22" -s 0'
# 抓完拉回本机
scp root@192.168.1.1:/tmp/fnsync.pcap ~/fnsync-cli/lab/
tshark -r lab/fnsync.pcap -Y 'quic || tcp.flags.syn==1' -T fields -e ip.dst -e udp.dstport -e tcp.dstport | sort | uniq -c
```

判读要点：

- 首包是 UDP（QUIC/KCP）还是 TCP？端口固定还是随机？
- 有没有先走 HTTPS（拿中继/解析服务地址）再打洞？
- `server_handshake` 阶段的明文结构（若在隧道内，需要 TLS key 或换 KCP 明文段再抓）。

### 2.3 对照实验矩阵（`lab/LAB-MATRIX.md` 逐行填）

| # | 操作（在 Windows 侧） | 观察点（NAS 侧文件系统 / 客户端日志） |
|---|---|---|
| 1 | 新建 1 个 20 B 文本 | NAS 上出现同名文件所需时间、是否先写临时文件 |
| 2 | 修改同一文件 | 是否整文件重传还是只传块（看字节量） |
| 3 | 删除该文件 | NAS 上：立即消失？进回收站？进 `.stversions`？（**这是核心问题**） |
| 4 | 改名 | 是否识别为 rename（字节量远小于重传 = 是） |
| 5 | 在 NAS 侧直接新建一个文件 | 「仅上传」任务下，Windows 侧是否会把它删掉（验证镜像语义） |
| 6 | 双侧同时改同一文件 | 产生什么冲突文件、命名规则 |
| 7 | 1 GB 大文件 | 分块大小（抓包看块边界）、校验算法耗时 |
| 8 | 断网再恢复 | 重连后是否重新全量扫描 |

第 3、5 行直接决定"我们该给 Linux 端实现什么"——如果确认是镜像语义，那 Linux 端只要保证
**自己的索引是唯一真相**即可，不需要跟 Syncthing 协商任何东西。

## 3. 另一条更快的路：拿 NAS 的 `trim.sync_server` Linux 二进制

它是同一个产品的"另一端"，`installType=root`，载荷在系统分区，`trim-cli file` 只放行 `/vol*`，
`/vol4/@appcenter`、`/vol4/@appmeta`、`/vol4/@apptemp` 里都没有它 → **`[静态排查结论]` 现有
只读 API 拿不到**。

可选的取法（按代价）：

1. **fnOS ISO**：里面有 `trim.sync_server` 的 `.fpk`。ISO 在 `iso.liveupdate.fnnas.com`，本网段被
   403（host 级封禁）→ 换出口（手机热点/家里宽带）下载后拷入。
2. **NAS 本地导出**：fnOS 有"配置备份/应用备份"能力，某些版本会把已装应用打成包；或通过
   `docker run --privileged -v /:/host` 起容器读系统分区（需要 NAS 允许该挂载，且**属于改动生产**，
   须先确认）。→ 优先级低，风险高。
3. **放弃 NAS 二进制**，只做动态 oracle（§2）。协议测绘本身不依赖它。

> 我的建议：先做 §2（纯观察，零风险、信息量最大），ISO 那条并行让你用别的网络下一份放进来。

## 4. 红线

- 不动生产 NAS 上的 `trim.sync_server` 配置与任务。
- 不在生产 NAS 上起第二个实例（会和现役实例抢同一批任务）。
- 所有实验只在 `FNSYNC_LAB` 目录、只在 Windows VM 侧发起。
