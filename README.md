# NoFRP — 全透明 IP 级内网穿透系统

NoFRP 是一套研究性的 IPv4 三层隧道系统：公网服务端只有 **一个公网 IPv4 地址**，
内网客户端位于 NAT/家庭网络之后，只需主动向外建立一条 TCP 连接。之后，访问者
发往该公网 IP 的 **完整 IP 数据包** 经隧道转交客户端，由客户端注入其本地协议栈，
因此客户端上的业务程序能够直接使用公网 IP，并看到访问者的真实源地址。

NoFRP 不是端口映射，也不是应用层代理：它不监听业务端口、不终止业务 TCP 连接、
不重建业务连接，TCP/UDP/ICMP 以及其它可转发的 IPv4 协议均按原始数据包处理。

> 实验性研究项目。默认使用 TLS 1.3 + 预共享令牌认证；请在你有权管理的网络中
> 使用。安全模型与残余风险见 [docs/security.md](docs/security.md)。

## 已实现并实测通过的能力

| 能力 | 状态 |
| --- | --- |
| 客户端在 NAT 后主动建立隧道，无需入站端口映射 | ✅ 集成测试 |
| 客户端 TUN 网卡承载公网 IP，本地业务程序直接使用 | ✅ 集成测试 |
| 访问者到客户端 TCP / UDP / ICMP 全透明转发 | ✅ 集成测试（含 3000 字节分片） |
| 客户端业务程序看到访问者真实源 IP | ✅ 集成测试（echo 服务端日志） |
| 访问者看到的响应源地址为被映射公网 IP | ✅ 集成测试 |
| 无需逐端口映射，任意业务端口 | ✅ 集成测试（7000/8080/9000/9001） |
| **承载端口与业务端口相同**（访问者访问 7000 时命中客户端业务） | ✅ 集成测试 |
| 非 TCP/UDP 协议（IPv4 protocol 253）转发 | ✅ 集成测试 |
| IPv4 非首分片传输 | ✅ 集成测试 |
| 公网 IP 地址冲突处理（客户端网络命名空间隔离） | ✅ 集成测试 |
| 承载连接不被自身隧道重复捕获 | ✅ 集成测试 + nft 规则审查 |
| 隧道断线、NAT 地址变化后自动重连 | ✅ 集成测试 |
| 未授权客户端无法接管隧道 | ✅ 集成测试 |
| 非法帧、超长帧、伪造源地址被拒绝 | ✅ 集成测试 + 单元测试 |
| 隧道不可用时不泄漏业务流量 | ✅ 集成测试（路由与抓包验证） |
| 正常退出 / SIGKILL 后的网络配置恢复 | ✅ 集成测试 |
| 20 秒混合负载下无 fd / 内存增长 | ✅ 集成测试 |

实测性能（本机 veth 测试网络，非广域网）：TCP 单流 **2.65–3.22 Gbps**（100 MiB），
TCP 往返时延 **0.06–0.10 ms**；UDP 无节流突发（12000 × 1200 B，约 92k pps）成功
**42–79%**；模拟 20 ms 延迟 + 0.5% 丢包时 TCP 单流 **21.6–211 Mbps**（波动大）、UDP 成功
**77–100%**。详见 [docs/performance.md](docs/performance.md) 与
[docs/limitations.md](docs/limitations.md)。

## 架构一览

```
                       公网 IPv4: 203.0.113.10
  访问者                      │
 198.51.100.10                │
      │  完整 IP 包           │
      ▼                       ▼
 ┌─────────┐   nftables PREROUTING (mangle)   ┌──────────────────┐
 │ 互联网   │ ──────────────────────────────▶ │ nofrp_server     │
 └─────────┘   daddr=P → NFQUEUE (业务包)      │  · 承载监听 :7000 │
      ▲                                        │  · NFQUEUE → 隧道 │
      │  返回包：TUN/raw 注入内核 → eth0        │  · TLS + 令牌认证 │
      │                                        └────────┬─────────┘
      │                                                 │ TLS/TCP 承载
      │                                        ┌────────▼─────────┐
      │                                        │ NAT 路由器        │
      │                                        └────────┬─────────┘
      │                                                 │ 客户端主动出站
      │                                        ┌────────▼─────────┐
      │                                        │ nofrp_client     │
      │                                        │ 主机命名空间      │
      │                                        │  └ nofrp-biz 命名空间
      │                                        │     └ TUN nofrp0 = P/32
      │                                        │        └ 业务程序
      └────────────────────────────────────────┘
```

承载连接与业务连接共享同一个公网 IP 和同一个端口：客户端先发送一个带
HMAC-SHA256 签名的 UDP "knock"，服务端据此为客户端**实际观察到的公网源地址**
打开一个短暂的 nftables pinhole，只允许该地址的 TCP SYN 进入本地监听套接字；
其余所有访问者的 SYN/数据（包括发往同一端口 7000 的）都被转发给客户端。
详见 [docs/architecture.md](docs/architecture.md) 与 [docs/routing.md](docs/routing.md)。

## 快速开始

### 1. 构建

依赖：GCC/Clang、make、OpenSSL 开发包、libnetfilter_queue 开发包、Linux 头文件。

```bash
sudo apt install build-essential libssl-dev libnetfilter-queue-dev   # Debian/Ubuntu
sudo pacman -S base-devel openssl libnetfilter_queue                 # Arch
make
make test          # 单元测试
```

生成的可执行文件：`nofrp_server`、`nofrp_client`。

### 2. 服务端

```bash
sudo scripts/gen-certs.sh /etc/nofrp/tls        # 输出证书 SHA-256 指纹
sudo cp configs/server.example.conf /etc/nofrp/server.conf
sudo sh -c 'echo "1 $(openssl rand -hex 32) client1" > /etc/nofrp/clients.conf'
sudo chmod 600 /etc/nofrp/server.conf /etc/nofrp/clients.conf
sudo ./nofrp_server --config /etc/nofrp/server.conf
```

`nofrp_server` 会自行安装/清理 nftables 规则表、按需打开 IPv4 转发、创建注入
TUN，并把原始 sysctl 值记录到状态文件。运维选项：`--dry-run`（只打印将执行的
网络修改）、`--check-env`（检查接口/TUN/nft/端口/证书等运行环境）、`--check`
（只校验配置）、`--cleanup`（异常退出后恢复网络）。

### 3. 客户端

```bash
sudo cp configs/client.example.conf /etc/nofrp/client.conf
# 编辑 server_host / public_ip / client_id / token / tls_fingerprint
sudo ./nofrp_client --config /etc/nofrp/client.conf
```

客户端在 `nofrp-biz` 网络命名空间中创建 TUN（默认 `nofrp0`），配置公网 IP/32，
并把源地址为该公网 IP 的出站流量策略路由到 TUN。**业务程序必须运行在该命名
空间中**（原因见架构文档中的 local 路由表冲突分析）：

```bash
sudo nofrp_client exec --config /etc/nofrp/client.conf -- /usr/sbin/sshd -D
# 或交互式：
sudo nofrp_client exec --config /etc/nofrp/client.conf -- bash
```

现在，公网访问者直接连接 `203.0.113.10:<任意业务端口>` 即可，无需在路由器上
做任何端口映射。

### 4. 运行集成测试

测试会在一组私有 network namespace 中构建“访问者 / 互联网 / 公网服务端 /
家庭 NAT / 内网客户端”拓扑，不触碰宿主网络配置：

```bash
sudo bash tests/integration/run-tests.sh
```

## 仓库结构

```
nofrp/
├── Makefile                 构建、单元测试、安装
├── include/                 公共头文件（协议、配置、TUN、netns、传输层…）
├── src/common/              公共模块
├── src/server/              公网服务端
├── src/client/              内网客户端
├── configs/                 服务端/客户端配置示例
├── scripts/                 证书、部署检查、清理脚本
├── contrib/                 systemd 单元
├── tests/unit/              单元测试（321 项断言）
├── tests/integration/       四节点网络拓扑集成测试（49 项检查）
├── tests/benchmark/         性能/稳定性测试（集成套件内置）
└── docs/                    架构、协议、路由、安全、部署、测试、性能、限制
```

## 文档

- [docs/architecture.md](docs/architecture.md) — 架构、数据路径、方案取舍
- [docs/protocol.md](docs/protocol.md) — 隧道协议 v1 线格式与状态机
- [docs/routing.md](docs/routing.md) — 路由、Netfilter、地址冲突与端口复用
- [docs/security.md](docs/security.md) — 威胁模型、认证、限制与最小权限
- [docs/deployment.md](docs/deployment.md) — 部署、systemd、云平台差异、排障
- [docs/testing.md](docs/testing.md) — 测试环境、矩阵与实测记录
- [docs/performance.md](docs/performance.md) — 性能测试方法与结果
- [docs/limitations.md](docs/limitations.md) — 已知限制与未解决问题
- [docs/development-log.md](docs/development-log.md) — 开发过程与已修复缺陷

## 运行要求

- Linux ≥ 4.15（x86_64 实测；ARM64 未单独验证），内核需支持 TUN、nf_tables、
  NFQUEUE、network namespace。
- 用户态：`ip`（iproute2）、`nft`（nftables ≥ 0.9）、`ethtool`（可选，用于关闭
  GRO）、OpenSSL ≥ 1.1.1。
- 需要 root 或 CAP_NET_ADMIN/CAP_NET_RAW（服务端）以及
  CAP_SYS_ADMIN/CAP_NET_ADMIN（客户端）。
- 仅支持 IPv4。

## 许可

MIT，见 [LICENSE](LICENSE)。
