# 续传 checksum 的 oracle 样本

2026-12-01 用 `tools/tcpcut.py`（透明 TCP 中继，转发到 300 万字节就停住）逼官方客户端
走了一次真续传，抓到的**客户端与服务端一致的**校验值：

| 项 | 值 |
|---|---|
| 文件 | `oracle-cut.bin`（8 MiB，`os.urandom` 生成，见同目录） |
| 续传 offset | `2981888` |
| `server_resume_checksum` | `f715b6c0a85813ebb4fa32e41ba885a6` |
| `client_resume_checksum` | `f715b6c0a85813ebb4fa32e41ba885a6`（相同） |
| 文件 md5 | 见 `md5.txt` |

已排除的算法（都不等于该值）：md5/sha1/sha256 的裸前缀（**1..8M 全长度扫描过**）、
常见块大小（4K/64K/256K/512K/1M/2M/4M）下的"块 md5 拼接/块 md5+长度/hex 拼接"、
以及用 12 字节签名头 `72 73 01 36 00 00 04 00 00 00 00 10` 拼出来的变体。

⇒ 还差服务端 `partial_md5_async` 的实现。这个样本可用于回归验证候选实现。


## 已破解（2026-12-02）

```
resume_checksum = md5( content[offset-4096 : offset] )
```

服务端 `GET /sync/upload` 的响应头 `x-diffmd5` 就是这个值；客户端把同一个值放进
`POST /sync/genapply` 的 `x-checksum`，配合 `x-offset` / `x-bodylen=剩余长度` 即可续传。
三个样本（含本目录 8 MiB 文件的两段）全部验证一致。


## 目录里现在有什么

| 文件 | 用途 |
|---|---|
| `oracle-cut.bin` | 8 MiB 实测样本（`os.urandom`），两段 offset 的期望值都在 `samples.jsonl` |
| `samples.jsonl` | 三个 `{offset, checksum}` 实测样本 |
| `md5.txt` | `oracle-cut.bin` 自身的 md5 |
| `test_resume.py` | 离线回归：算法样本 / 向下试探 / `_resolve_resume` 五种判定 / 进度表 / 头部规则 |
| `e2e_resume.py` | 端到端：经 `tcpcut` 掐断上传，验证客户端自己续上且落地字节一致 |

```bash
# 离线（不碰 NAS）
python3 lab/oracle/test_resume.py

# 端到端：先在 NAS 上起中继，再跑客户端
ssh <nas> 'sh /tmp/run_cut.sh 3000000 5 once'
python3 lab/oracle/e2e_resume.py --host <nas> --user <u> --password '<pw>' --proxy <nas>:15700
```

## 边界（都实测过，别再试）

- **rewind 不行**：`x-offset` 必须等于服务端 temp 长度；报小了连接直接被关，
  `sync_server` 日志里连 `upload::apply` 都不出现。向下 4096 试探只能用来诊断，不能用来续传。
- **offset=0 带 `x-checksum` 无害**：服务端照收，落地字节正确；客户端仍然只在续传时发它。
- **temp 什么时候还在**：连接挂着、或挂几秒再掐——temp 都保留；立刻 close 多半丢。
  挂着的时候服务端持有 `queue_lock`，第二个上传请求会一直等锁，所以"断开立刻重问 offset"更划算。
- **connid 必须每机唯一**：和官方客户端撞 connid 会互相 replace 会话，
  被顶掉的一方所有请求返回 494 `decrypt_http_header_u8: Decryption failed`。
