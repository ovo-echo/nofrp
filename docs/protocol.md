# NoFRP 隧道协议 v1

本文件是 NoFRP v1 的线格式规范。所有多字节整数均为 **大端序（网络字节序）**。
协议版本号当前为 `1`。实现位于 `src/common/protocol.c`，单元测试见
`tests/unit/test_units.c`，独立实现的协议测试客户端见
`tests/integration/tools/proto_client.py`。

## 1. 承载

- 初始版本使用 **TCP**（默认端口 7000），并在其上使用 **TLS 1.2/1.3**（OpenSSL）。
- TLS 承担机密性与完整性；协议自身再提供应用层身份认证（预共享令牌 HMAC）。
- 隧道帧是承载字节流上的应用层分帧，**不得假设一次 read 对应一个帧**。
- `queue`/`knock` 之外的帧不会在链路上出现明文（除非显式启用 `plaintext=yes`）。
- 明文实验模式：两侧都必须显式配置 `plaintext = yes`，日志给出安全警告，仅用于
  隔离实验环境。

## 2. 帧格式

每个帧 = 24 字节固定头 + `length` 字节载荷。

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0 | 4 | magic | `0x4E4F4652`（"NOFR"） |
| 4 | 1 | version | 必须为 `1` |
| 5 | 1 | type | 见下表 |
| 6 | 1 | flags | v1 必须为 0；非 0 视为协议错误 |
| 7 | 1 | reserved | 必须为 0 |
| 8 | 2 | length | 载荷字节数，0..65535 |
| 10 | 2 | reserved | 必须为 0 |
| 12 | 4 | seq | 发送方向递增序号，仅用于诊断 |
| 16 | 8 | session | 会话 ID；认证完成前为 0 |
| 24 | length | payload | 类型相关 |

最大载荷：编译期上限 `65535`；运行期上限由配置 `max_frame - 24` 决定
（默认 `1600 - 24 = 1576`）。读取到超过运行期上限的 `length` 立即断开连接，
不分配对应缓冲区。

## 3. 帧类型

| 值 | 名称 | 方向 | 载荷长度 | 说明 |
| --- | --- | --- | --- | --- |
| 1 | HELLO | C→S | 28 | 客户端身份与参数 |
| 2 | CHALLENGE | S→C | 40 | 服务端随机挑战（session 在帧头） |
| 3 | AUTH | C→S | 36 | 令牌 HMAC 响应 |
| 4 | AUTH_OK | S→C | 16 | 认证成功，协商参数 |
| 5 | AUTH_FAIL | S→C | 2 | 认证失败（随后关闭） |
| 6 | IPV4 | 双向 | 20..65535 | 一个完整 IPv4 包 |
| 7 | PING | 双向 | 16 | 保活 |
| 8 | PONG | 双向 | 16 | 保活应答 |
| 9 | CLOSE | 双向 | 2 | 正常关闭/被替换/超时 |
| 10 | ERROR | 保留 | - | v1 未使用 |
| 11 | KNOCK | C→S（UDP） | 36 | 不在帧流中，见第 5 节 |
| 12 | KNOCK_ACK | S→C（UDP） | 16 | 不在帧流中 |

### 3.1 HELLO（28 字节）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | client_id u32 | 数字身份，必须已在服务端 `clients.conf` 中 |
| 4 | version_min u16 | 客户端支持的最低协议版本 |
| 6 | version_max u16 | 客户端支持的最高协议版本 |
| 8 | mtu u16 | 客户端 TUN MTU（576..9000） |
| 10 | flags u16 | 保留，必须为 0 |
| 12 | nonce[16] | 客户端随机数（诊断/日志用） |

服务端校验版本区间包含 1；未知 client_id 回 `AUTH_FAIL(UNKNOWN_CLIENT)`。

### 3.2 CHALLENGE（40 字节）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | ts_ms u64 | 服务端墙钟毫秒（仅诊断） |
| 8 | challenge[32] | CSPRNG 随机字节 |

帧头中的 `session` 字段就是本次会话的随机 ID（非 0）。

### 3.3 AUTH（36 字节）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | client_id u32 | 必须与 HELLO 一致 |
| 4 | hmac[32] | 见下 |

```
HMAC-SHA256(
  key  = token (32 字节，客户端配置文件中 64 位十六进制解码)
  data = "NOFRP-AUTH-v1" (13 字节)
       || client_id (u32 大端)
       || session_id (u64 大端，即 CHALLENGE 帧头)
       || challenge (32 字节)
)
```
比较使用常数时间比较。挑战在 `AUTH_CHALLENGE_TTL_MS = 30000 ms` 后过期。
连续失败达到阈值（默认 8 次/60 秒/源 IP）后，该源地址的新连接会被拒绝，
直到窗口滑出。

### 3.4 AUTH_OK（16 字节）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | mtu u16 | 服务端注入 MTU |
| 2 | flags u16 | 保留 |
| 4 | heartbeat_ms u32 | 服务端心跳间隔 |
| 8 | timeout_ms u32 | 服务端判定承载死亡的时间 |
| 12 | max_frame u32 | 服务端可接受的最大帧长（含头） |

客户端采用 `min(自身 max_frame, 服务端 max_frame)`，心跳/超时以服务端值为准
（不小于心跳的 2 倍）。

### 3.5 AUTH_FAIL（2 字节）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | code u8 | 1 未知客户端；2 HMAC 错误；3 重放；4 限速；5 协议错误 |
| 1 | retry_after_s u8 | 建议重试延迟（秒），0 表示不指定 |

### 3.6 IPV4（20..65535 字节）

载荷是一个 **完整的 IPv4 数据包**：从版本/IHL 到 IP 总长度为止，包含 IP 头、
传输层头与载荷，不包含以太网头。服务端/客户端都校验：

- 版本 = 4，IHL ≥ 5 且 IHL ≤ 长度；
- IP 总长度 == 载荷长度（不允许尾随字节）；
- 协议字段非 0；
- 服务端额外要求源地址 = 被映射公网 IP（或 `allowed_srcs` 中的前缀）；
- 客户端额外要求目的地址 = 被映射公网 IP。

非首分片没有传输层端口字段，协议不做任何端口相关假设，按原样转发。

### 3.7 PING / PONG（16 字节）

| 偏移 | 字段 |
| --- | --- |
| 0 | ts_ms u64（发送方时间，原样回显） |
| 8 | nonce u64（原样回显） |

任一方在 `heartbeat_ms` 无发送时发送 PING；收到任何帧都刷新 `last_rx`；
超过 `timeout_ms` 未收到帧则判定承载死亡。

### 3.8 CLOSE（2 字节）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | code u8 | 0 正常；1 错误；2 认证；3 协议；4 被新会话替换；5 超时；6 服务端关闭；7 背压 |
| 1 | reserved | 0 |

## 4. 状态机

```
客户端                                         服务端
IDLE ─knock─▶ CONNECT ─TLS─▶ HELLO ───────▶ WAIT_HELLO
                                  ◀────── CHALLENGE
AUTH ──────────────────────────────────▶ WAIT_AUTH
                                  ◀────── AUTH_OK / AUTH_FAIL
RUN ◀────────────────────────────────────▶ RUN
  │ PING/PONG、IPV4 双向                         │
  └── 超时/错误/CLOSE ─▶ IDLE ─退避─▶ 重新 knock ─┘
```

任何一方在状态不允许时收到帧、收到非法帧、或会话 ID 不匹配（HELLO 之外），
都发送 `CLOSE(PROTOCOL)` 并关闭连接。服务端对同一公网 IP 只保留一个 `RUN`
会话；新的合法认证会替换旧会话（旧会话收到 `CLOSE(REPLACED)`）。

## 5. Knock（承载连接的首次识别）

Knock 是一个 **UDP 数据报**，直接发往公网 IP:承载端口，载荷 36 字节，不带帧头：

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | client_id u32 | 身份 |
| 4 | ts_ms u64 | 客户端墙钟毫秒 |
| 12 | nonce u64 | CSPRNG 随机数 |
| 20 | tag[16] | HMAC 前 16 字节 |

```
tag = HMAC-SHA256(token,
        "NOFRP-KNOCK-v1" (14 字节)
        || client_id (u32 大端)
        || ts_ms (u64 大端)
        || nonce (u64 大端))[0..16]
```

服务端校验：

1. client_id 存在；
2. 时间戳与本地墙钟相差不超过 ±60 秒（允许一定的时钟偏差）；
3. HMAC 常数时间比较；
4. nonce 未在最近 64 个 nonce 中出现（每客户端独立缓存）。

通过后：把观察到的 UDP 源 IP 加入 nftables `pinhole4` 集合（超时
`pinhole_ms`），并回送 KNOCK_ACK：

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | magic u32 | `0x4E4B4131`（"NKA1"） |
| 4 | client_id u32 | 原样 |
| 8 | observed_ip u32 | 服务端看到的公网源 IP |
| 12 | observed_port u16 | 服务端看到的源端口 |
| 14 | reserved u16 | 0 |

KNOCK_ACK 仅作诊断/日志用途，不参与安全决策。重放的 knock 被静默丢弃；
缺省情况下同一 nonce 不会重复打开 pinhole。

## 6. 错误处理约定

- 非法帧（magic/version/flags/reserved/type/length 任一不合法）：立即断开，
  记录安全日志；不尝试“跳过”该帧。
- 部分读取、粘包、拆包由增量解析器处理；解析器不假设 read 边界。
- 认证前的非 HELLO 帧、认证后的重复 HELLO、错误会话 ID：协议错误。
- 服务端对业务包还会做源地址授权；客户端对业务包做目的地址校验。
- 任何无法解析的 UDP 数据报（非 knock）按普通业务 UDP 转发，不影响承载。

## 7. 版本兼容性

- `version` 不匹配的帧直接拒绝（不尝试猜测）。
- HELLO 携带 `version_min/version_max`，服务端只接受包含 1 的客户端。
- 新增帧类型应使用新的 type 值；旧实现遇到未知 type 会断开连接，因此大的
  协议变更需要提升版本号并在两侧同时升级。
