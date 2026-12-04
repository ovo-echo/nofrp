# 测试报告

本文件记录 NoFRP 实际执行过的单元测试与集成测试，以及测试环境的边界。所有
结果都来自本机真实运行，**没有伪造或推算的数据**。

## 1. 测试环境

- 主机：Arch Linux，内核 `7.3.6-zen1-2-zen`，x86_64。
- 运行方式：测试套件在一个 **私有 user namespace + mount namespace + network
  namespace** 中创建全部测试网络，不修改宿主网络配置。
- 工具：gcc 15、OpenSSL 4.1.1、libnetfilter_queue 1.0.5、nftables 1.1.7、
  iproute2 7.3.0、Python 3.14、tcpdump 4.99、util-linux（nsenter）、tc/netem。
- 本环境没有 `CAP_NET_ADMIN` 的宿主权限，测试使用 `unshare -Urnm` 获得完整
  capabilities，并从私有 tmpfs 提供 `/dev/net/tun` 设备节点；这等价于在普通
  root Linux 主机上直接运行。
- 未覆盖：真实广域网/公网服务器、真实网卡（全部为 veth）、ARM64、IPv6、
  云平台 1:1 NAT。这些在 [limitations.md](limitations.md) 中说明。

## 2. 单元测试

```bash
make test
```

`tests/unit/test_units.c` 共 **321 项断言**，覆盖：

| 组 | 内容 |
| --- | --- |
| crypto_vectors | HMAC-SHA256 RFC 4231 向量、SHA-256 向量 |
| util | 整数/大小/布尔/IPv4 解析、hex、常数时间比较 |
| frame_roundtrip | 帧编码/解码、magic/version/flags/type 拒绝、缓冲区边界 |
| reader | 逐字节喂入、粘包（一次多帧）、超长帧拒绝、回调中止 |
| control_payloads | HELLO/CHALLENGE/AUTH_OK/PING/CLOSE 编解码与长度校验 |
| auth_hmac | 认证 HMAC 的固定向量（与 Python 实现交叉验证） |
| knock | knock 构建/验证、错误令牌、错误 ID、过期时间、篡改 |
| ipv4 | IPv4 校验和、结构校验、UDP/TCP/ICMP 校验和修复、分片跳过 L4 |
| config | 文件+命令行覆盖、范围检查、未知键 |
| netns_names | 命名空间名合法性 |
| tunnel_stream | 通过 socketpair 的逐字节拆帧、会话/序号、发送队列上限 |

实际输出（2026-12-03）：

```
crypto_vectors       ok
util                 ok
frame_roundtrip      ok
reader               ok
control_payloads     ok
auth_hmac            ok
knock                ok
ipv4                 ok
config               ok
netns_names          ok
tunnel_stream        ok

321 checks, 0 failures
```

## 3. 集成测试拓扑

```
        ┌──────────── int (bridge br0, 无 IP) ────────────┐
        │             │                  │                │
   veth p-vis    veth p-srv        veth p-nat          (L2 网段)
        │             │                  │
   [vis] 访问者    [srv] 公网服务端     [nat] 家庭 NAT
  198.51.100.10   198.51.100.1/24     198.51.100.20/24 (wan0)
  (默认路由无)                         10.10.0.1/24    (lan0)
                                             │
                                        veth p-cli
                                             │
                                        [cli] 内网客户端
                                        10.10.0.2/24，默认路由 10.10.0.1
                                             │
                                      ┌──────┴───────────────┐
                                      │ nofrp-biz 命名空间    │
                                      │  nofrp0 = 198.51.100.1/32
                                      │  TCP/UDP echo 7000/8080
                                      │  bench sink 9000-9003
                                      └──────────────────────┘
```

- `nat` 执行 `masquerade`（10.10.0.0/24 → wan0）与 IPv4 转发；
- 服务端承载端口 7000 与业务端口 7000 **相同**；
- 访问者、客户端、服务端都在独立 netns 中，测试不依赖真实公网。

运行：

```bash
sudo bash tests/integration/run-tests.sh            # 约 3–5 分钟
sudo bash tests/integration/run-tests.sh --keep     # 保留环境以便手工检查
```

测试脚本会在 `tests/results/` 之外生成 `run/integration/` 日志（服务器/客户端/
echo/基准输出）与 `tests/results/*.out` 汇总。

## 4. 集成测试结果

2026-12-03 全量运行：**49 passed, 0 failed, 0 skipped**（下表按功能分组列出主要用例）。

| # | 用例 | 结果 | 证据 |
| --- | --- | --- | --- |
| 0a | 服务端 `--check-env` 环境自检 | ✅ | 接口/TUN/nft/端口/证书全部通过 |
| 0b | 客户端 `--check-env` 环境自检 | ✅ | TUN/netns 目录/DNS/路由全部通过 |
| 0c | 服务端未启动时客户端冷启动重试 | ✅ | 进程存活、持续退避重连 |
| 0d | 服务端启动后隧道自动建立 | ✅ | 无人工干预 |
| 0e | 客户端主机命名空间普通网络不受影响 | ✅ | 隧道运行时仍可 ping 家庭网关 |
| 1 | TCP 业务流量走承载端口 7000 | ✅ | visitor 到 `P:7000` 回显成功 |
| 2 | 客户端程序看到访问者真实源 IP | ✅ | echo 日志 `peer=198.51.100.10`；UDP/ICMP 响应源地址被校验为 `P` |
| 3 | 普通端口 8080 TCP 转发 | ✅ | 回显成功 |
| 4 | 承载端口 7000 UDP 转发 | ✅ | 回显成功 |
| 5 | 8080 UDP 转发 | ✅ | 回显成功 |
| 6 | ICMP Echo 透明转发 | ✅ | 原始套接字收到 reply |
| 7 | ICMP 端口不可达（错误报文） | ✅ | UDP 连接收到 `ECONNREFUSED` |
| 8 | 3000 字节 UDP（双向分片，含非首分片） | ✅ | 3000 字节完整回显 |
| 9 | IPv4 protocol 253（非 TCP/UDP） | ✅ | 原始协议回显 |
| 10 | 8 路并发 TCP | ✅ | 8/8 成功 |
| 11 | 承载连接与业务连接并存于 7000 | ✅ | 服务端 `ss` 显示 established 承载 |
| 12 | 错误令牌客户端无法建立隧道 | ✅ | evil 客户端日志无 tunnel up |
| 13 | 合法隧道不受未授权客户端影响 | ✅ | 业务照常 |
| 14 | 非法 magic 帧被拒绝 | ✅ | 服务端协议错误并断开 |
| 15 | 超长帧被拒绝 | ✅ | reader 拒绝 5000 字节帧 |
| 16 | 错误 AUTH HMAC 被拒绝 | ✅ | 收到 AUTH_FAIL |
| 17 | 伪造源地址（8.8.8.8）被丢弃且会话存活 | ✅ | 服务端日志 `tried to inject source` |
| 18 | 协议测试后合法客户端自动重连 | ✅ | 新 tunnel up |
| 19 | SIGKILL 后状态文件保留 | ✅ | `client.state` |
| 20 | SIGKILL 后自动恢复（幂等清理陈旧 TUN） | ✅ | 新会话 + 业务恢复 |
| 21 | 异常退出后 `--cleanup` 删除命名空间 | ✅ | `/run/netns/nofrp-biz` 消失 |
| 22 | cleanup 后重启 | ✅ | 隧道恢复 |
| 23 | NAT 公网地址变化后恢复（198.51.100.20→.21） | ✅ | 新 knock + 新会话 |
| 24 | 隧道断开时业务流量不泄漏 | ✅ | 客户端 eth0 无业务包；业务 NS 只路由到 TUN |
| 25 | 服务端重启后重新连接 | ✅ | 新 tunnel up |
| 26 | 服务端重启后业务恢复 | ✅ | TCP 回显 |
| 27 | raw socket 注入模式 TCP/UDP/ICMP | ✅ | 三项均通过 |
| 28 | 明文实验模式可用并打印警告 | ✅ | 两侧日志 `PLAINTEXT carrier mode enabled` |
| 29 | TCP 往返时延 | ✅ | 2000 样本，平均 0.101 ms，约 9928 req/s |
| 30 | TCP 吞吐 | ✅ | 100 MiB，0.261 s，3216 Mbps |
| 31 | TCP 吞吐时的 CPU/RSS | ✅ | 服务端 0.15 s / 14.1 MiB；客户端 0.12 s / 12.0 MiB |
| 32 | UDP 突发吞吐 | ✅ | 12000 × 1200 B，接收 9519（79.3%） |
| 33 | 20 ms 延迟 + 0.5% 丢包（双向） | ✅ | RTT 62.0 ms；TCP 单流 178.6 Mbps（6 次 21.6–211）；UDP 78.8% |
| 34 | 20 秒混合负载稳定性 | ✅ | fd 12→12，RSS 14088→14092 KB |
| 35 | 负载后隧道健康 | ✅ | 最终 TCP 回显 |
| 36 | 服务端正常退出删除 nft 表 | ✅ | `nft list tables` 中无 nofrp |
| 37 | 服务端正常退出删除注入 TUN | ✅ | `ip link show nofrp-srv0` 失败 |
| 38 | 服务端正常退出恢复 ip_forward | ✅ | sysctl 回到 0 |

> UDP 突发下的丢包（6 次运行 21%–58%）是真实行为：单线程客户端来不及把
> ~92k pps 的 1200 字节数据报写进 TUN 队列，内核 qdisc 丢弃。它不是协议错误，
> 见性能报告与限制文档；在模拟 WAN 的 20 ms 延迟下丢包降为约 5%–23%。

## 5. 关键证据（摘自实际日志）

- 承载端口与业务端口共用：

```
11: iifname "eth0" ip daddr 198.51.100.1 tcp dport 7000 ip saddr @carrier4 accept
...
[server] client 1 authenticated from 198.51.100.20:56618 ... tunnel up
[echo]   tcp accept peer=198.51.100.10:37612
```

- 深分片用例：

```
$ probe udp --host 198.51.100.1 --port 8080 --size 3000
OK udp 198.51.100.1:8080 bytes=3000 avg_rtt_ms=1.29
```

- 源地址伪造：

```
[server] WRN client 1 tried to inject source 8.8.8.8 (allowed: 198.51.100.1)
proto_client: OK spoofed source frame did not kill the session
```

## 6. 复现说明

- 在普通 root Linux 主机上，`run-tests.sh` 会直接使用宿主 `/dev/net/tun`，
  并在 `/run/netns` 下创建临时命名空间；退出时全部清理。
- 若在受限容器内运行，脚本会自动检测并改用 `unshare -Urnm` + 私有 tmpfs
  `/dev`，无需额外参数。
- 低版本内核/nftables 可能导致 `pinhole4` 集合超时语法不可用；脚本会在设置
  阶段直接报错，而不是静默降级。
