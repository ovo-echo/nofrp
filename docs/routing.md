# 路由、Netfilter 与数据包处理路径

本文描述 NoFRP 实际使用的 Linux 网络机制、四条业务/承载路径，以及地址冲突的
处理方式。文中的 `P` 是被映射的公网 IPv4 地址，`T` 是承载端口（默认 7000），
`S` 是服务端，`C` 是内网客户端。

## 1. 服务端网络配置

服务端的公网地址 `P` 直接配置在物理接口（下例 `eth0`）上，或由云平台 1:1 NAT
映射到该接口地址（见第 8 节）。服务端**不**把 `P` 配置到注入 TUN 上。

```
# 由 nofrp_server 安装（表名可配置）
table ip nofrp {
    set pinhole4 { type ipv4_addr; flags timeout; }
    set carrier4 { type ipv4_addr; flags timeout; }

    chain prerouting {                 # hook prerouting, priority mangle
        iifname "eth0" ip daddr P tcp dport T ip saddr @carrier4 accept
        iifname "eth0" ip daddr P tcp dport T ip saddr @pinhole4 accept
        iifname "eth0" ip daddr P tcp dport 22 accept      # manage_ports
        iifname "eth0" ip daddr P udp dport 22 accept
        iifname "eth0" ip daddr P queue num 0
    }

    chain icmpout {                    # hook output, priority mangle
        ip daddr P icmp type { destination-unreachable, time-exceeded,
                               parameter-problem } queue num 1
    }
}
```

- `prerouting` 在路由决策**之前**执行，因此目的地址是本机 `P` 的包也能被截获。
- 前两条规则让承载连接的 SYN/报文绕过用户态队列进入本地 TCP 栈。
- 管理端口保持本地交付（SSH 等），可配置为逗号列表；承载端口本身不在此列。
- 其余全部入队。用户态对每个包给出 `accept`（仅承载 SYN 的容错路径）或 `drop`
  （业务包已被复制进隧道）。
- OUTPUT 链只抓“本机产生、目的为 P 的 ICMP 错误”，交给用户态转发给客户端。

### 1.1 注入 TUN 的内核参数

`inject_mode = tun` 时：

```
sysctl net.ipv4.ip_forward = 1
sysctl net.ipv4.conf.<srv_tun>.rp_filter = 0
sysctl net.ipv4.conf.all.rp_filter = 0
sysctl net.ipv4.conf.<srv_tun>.accept_local = 1
```

原因：客户端返回的包源地址是 `P`（本机地址），从 TUN “收到”后要经 `eth0`
转发出去。反向路径过滤会认为源地址是本地地址而丢弃；`accept_local` 允许接收
源地址为本机地址的包。原始值写入 `/run/nofrp/server.state`，正常退出/`--cleanup`
时恢复。`inject_mode = raw` 不需要这些参数。

## 2. 客户端网络配置

客户端进程运行在**主机命名空间**；TUN 与公网地址位于**业务命名空间**。

主机命名空间：

```
# 不做任何与 P 相关的配置；承载 socket 使用主机默认路由
ip route            # 默认经家庭网关
```

业务命名空间（由 `nofrp_client` 创建/配置）：

```
ip link set lo up
ip link set nofrp0 mtu 1400 up
ip addr add P/32 dev nofrp0
ip rule add from P lookup 100 pref 100
ip route add default dev nofrp0 table 100
ip route add default dev nofrp0              # 所有源的兜底出口
sysctl net.ipv4.conf.nofrp0.rp_filter = 0
sysctl net.ipv4.conf.all.rp_filter = 0
```

说明：

- `P/32` 在业务命名空间是本地地址，所以入站业务包（目的 `P`）经 `local` 表
  直接交付给业务 socket；`rp_filter=0` 允许源地址不在本命名空间路由表中的
  访问者包。
- 源地址为 `P` 的出站包命中 `from P` 策略规则进入表 100 → `nofrp0`。
- main 表的默认路由同样指向 `nofrp0`，用于业务程序**未绑定源地址**时（例如
  UDP `sendto` 只绑 `0.0.0.0`）：内核按出接口选源地址，`nofrp0` 上只有 `P`，
  于是源地址自动成为 `P`。这一点在集成测试的 UDP 用例中被验证。
- 主机命名空间没有 `P` 的本地地址，因此承载连接（目的 `P:T`）不会被 `local`
  表截获——这是命名空间隔离的关键收益。

## 3. 四条路径

### 3.1 公网访问者 → 客户端业务程序

```
visitor(198.51.100.10)
  ─▶ 互联网 ─▶ S:eth0 (dst=P)
  ─▶ nft prerouting: dst=P, 非承载 → NFQUEUE
  ─▶ nofrp_server: 校验、修正校验和、封装 IPV4 帧
  ─▶ TLS/TCP 承载（src=P, dst=visitor NAT 地址）
  ─▶ 家庭 NAT（conntrack 命中，无需入站映射）
  ─▶ C:主机命名空间 carrier socket
  ─▶ 客户端 write(nofrp0) ─▶ 业务命名空间协议栈
  ─▶ dst=P 是本地地址 → local 表 → 业务 socket（源 IP 保持访问者地址）
```

### 3.2 客户端业务程序 → 公网访问者

```
业务 socket（源=P, 目的=visitor）
  ─▶ 业务命名空间：from P → table 100 → nofrp0
  ─▶ 客户端 read(nofrp0) → IPV4 帧 → TLS/TCP 承载
  ─▶ nofrp_server：源地址必须=P；写入注入 TUN（或 raw sendto）
  ─▶ 内核转发：dst=visitor → eth0（源地址保持 P）
  ─▶ 互联网 → visitor
```

### 3.3 NoFRP 客户端 → NoFRP 服务端（承载）

```
carrier socket（dst=P:T）在主机命名空间
  ─▶ 主机 main 表默认路由 → 家庭网关
  ─▶ NAT：SNAT 为公网地址（如 198.51.100.20），conntrack 维护映射
  ─▶ S:eth0 (dst=P:T)
  ─▶ nft：源地址 ∈ carrier4/pinhole4 且 dport=T → accept
  ─▶ local 表 → TCP 监听/已建立套接字
```

### 3.4 NoFRP 服务端 → NoFRP 客户端（承载）

```
承载 socket（服务端，源=P:T）→ 路由 dst=客户端公网地址 → eth0
  ─▶ 互联网 → 家庭 NAT（conntrack 反向映射）→ 客户端主机命名空间
```

承载连接的源地址/端口在 NAT 外侧由 NAT 决定；服务端只信任经过 knock 认证的
客户端，不会因为源地址变化而把隧道交给未授权方。

## 4. 地址冲突分析

| 位置 | 冲突 | 处理 |
| --- | --- | --- |
| 服务端 | `P` 是本机地址，`local` 表优先于任何路由 | 在 PREROUTING 用 NFQUEUE 截获，不依赖路由 |
| 客户端主机 | 若 `P` 配置在主机 TUN 上，承载连接目的 `P` 被 `local` 表截获 | 业务命名空间隔离，主机命名空间不配置 `P` |
| 客户端业务 NS | 承载连接若也在业务 NS 会更糟 | 承载 socket 留在主机 NS |
| 服务端返回包 | 源地址 `P` 是本机地址，RPF 丢弃 | 注入 TUN 关闭 rp_filter + accept_local |
| 承载包自身 | 目的地址 `P`、端口 `T`，可能被业务规则再次捕获 | nft 首两条规则按源 IP 放行；用户态也做二次识别 |
| ICMP 错误 | 发往 `P` 的本机 ICMP 错误会丢失 | OUTPUT 链 NFQUEUE 1 → 隧道 → 客户端 |

## 5. 分片、MTU 与路径 MTU

- 客户端 TUN MTU 默认 1400，帧开销为 24 字节 + TLS 记录 5 字节 + TCP/IP 40 字节，
  在 1500 MTU 链路上仍有余量。
- 访问者发来的 IP 分片（含非首分片）作为完整 IP 包逐片转发；客户端协议栈负责
  重组，响应再按客户端 TUN MTU 分片，服务端逐片注入。集成测试用 3000 字节 UDP
  数据报验证了双向分片。
- 由互联网路由器产生、目的为 `P` 的 ICMP “需要分片/超时”等错误会被 NFQUEUE
  捕获并转发给客户端，因此端到端 PMTUD 在大多数情况下可用。
- 服务端本机内核产生的 ICMP 错误经 OUTPUT 队列转发（见上）。
- `inject_mode = tun` 要求服务端 TUN MTU ≥ 客户端 MTU；配置检查会拒绝
  `max_frame < mtu + 40`。

## 6. 连接跟踪与防火墙交互

- 承载连接占用 conntrack 表项；业务连接**也**会在服务端 conntrack 中留下表项
  （NFQUEUE 在 conntrack 之后执行）。业务包被用户态丢弃，表项会按超时老化。
  高连接速率场景需要关注 `nf_conntrack_max`（见限制文档）。
- 若服务端启用了其他防火墙，应保证本表的规则先于拒绝规则生效；NoFRP 只管理
  自己的 `ip nofrp` 表，不会清空或修改其它表。
- 客户端不使用 iptables/nftables；仅修改业务命名空间内的路由、规则与 sysctl。

## 7. 隧道不可用时的行为

- 客户端仍从 TUN 读取业务包，但因为不在 `RUN` 状态而直接丢弃并计数；
  业务命名空间内没有第二条出口，因此**不会回注到主机网络**。
- 服务端崩溃后 nft 表仍在（fail-closed），业务包被 NFQUEUE 丢弃而不是落到
  服务端本机协议栈；这避免了误暴露服务端端口。
- 服务端正常退出会删除自己的表并恢复 sysctl；客户端退出会删除 TUN/命名空间。

## 8. 源地址校验与地址归属

- **服务端（公网）**：NoFRP 注入的返回包源地址是 `P`，即服务端自己的公网地址。
  云平台的源地址校验（anti-spoofing）允许这种包；`allowed_srcs` 默认只允许 `P`，
  防止被入侵的客户端伪造任意源地址。若配置了额外的源前缀，必须确认云平台允许
  从该实例发出这些源地址。
- **客户端（家庭网络）**：业务命名空间里的响应包源地址是 `P`。如果它绕开隧道
  直接从家庭网关发出，NAT 会因为“源地址不属于本网段”而丢弃（或做 SNAT，导致
  访问者看到错误源地址）。因此业务流量必须经 TUN 回到服务端——这也是客户端
  使用独立命名空间、且不保留第二条业务出口的原因。
- **承载连接**：源地址由家庭 NAT 决定（如 `198.51.100.20`），属于合法 NAT 映射，
  不会触发源地址校验。

## 9. 云服务器：直绑公网 IP 与平台 1:1 NAT

v1 明确支持“公网 IP 直接配置在服务端接口上”的部署（本文默认情形）。
对于云平台把公网 IP 1:1 NAT 到实例私网地址的情况，实例看到的入站包目的地址
是私网地址，NoFRP 无法据 `public_ip` 截获；该场景需要额外的地址改写层
（入站目的改写成 `P`、出站源地址改回私网地址，再由平台 NAT 还原），v1 未实现。
详见 [limitations.md](limitations.md)。

## 10. 承载包被自身规则重复捕获？

承载连接的目的地址是 `P`、端口是 `T`，因此它的入站 SYN/报文也会命中“目的 P”
的截获规则。逐项处理如下：

- nft 的前两条规则以 `ip saddr @carrier4` / `@pinhole4` 先 `accept`，承载报文
  在进入 NFQUEUE 之前就回到内核；集合更新与会话建立是同步的。
- 若因集合更新的极短时序窗口，承载报文仍被送入队列，用户态会再次判断
  （TCP、目的端口 = T、源 IP 在 pinhole 或等于当前会话 peer）并返回 `ACCEPT`。
- 服务端发出的承载报文走本机 OUTPUT 路径，不经过 PREROUTING 的入站规则；
  OUTPUT 链只匹配“发往 P 的 ICMP 错误”，不会匹配承载流量。
- 被隧道封装的业务包是承载 TCP 的载荷，不会以原始 IP 包的形式再次出现在
  PREROUTING；服务端注入的返回包走 TUN/raw，也不匹配 `iifname <iface>` 的规则。

因此不存在“隧道包被自身再次捕获并回灌隧道”的环路；集成测试中持续 20 秒的
混合负载与 100 MiB 批量传输未出现报文放大或会话异常。
