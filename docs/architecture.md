# NoFRP 架构设计

## 1. 目标与边界

NoFRP 的目标是在只有 **一个公网 IPv4 地址** 的服务端上，把该地址的业务流量以
**IP 层透明** 的方式交给位于 NAT 之后、没有公网 IP 的客户端：

- 客户端业务程序直接使用该公网 IP 提供服务；
- 访问者的真实源 IP 原样到达客户端；
- 响应包的源地址是公网 IP；
- 不逐个映射端口，不为业务端口建立监听socket，不终止/重建业务连接；
- 承载连接（客户端↔服务端）与业务流量使用同一公网 IP，并允许 **同一端口**。

不在 v1 范围内：IPv6、多客户端共享同一个公网 IP、跨服务端的负载均衡、应用层
协议识别、广域网性能调优（见 [limitations.md](limitations.md)）。

## 2. 组件

| 组件 | 作用 |
| --- | --- |
| `nofrp_server` | 公网侧：安装 nftables 规则、从 NFQUEUE 取业务包、维护承载会话、把客户端返回的包注入内核 |
| `nofrp_client` | 内网侧：主动建立 TLS/TCP 承载、创建业务命名空间与 TUN、在协议栈与隧道之间搬运 IP 包 |
| 公共模块 | 帧编解码、TLS 传输、有界发送队列、配置、日志、netns/TUN/ip/nft 封装 |
| 测试工具 | 四节点 netns 拓扑、独立协议客户端、TCP/UDP/原始协议探针、吞吐/时延基准 |

## 3. 核心难点与解决方式

### 3.1 目的地址是本机地址，路由无法把包送进 TUN

如果服务端把公网 IP `P` 配置在 `lo`/`eth0`/TUN 上，内核的 `local` 路由表
（规则优先级 0）会把所有目的地址为 `P` 的包送交本机协议栈，**不会**经过普通
路由转发到 TUN。因此不能靠“给 TUN 加一条 P 的路由”来截获入站业务包。

解决：在 **PREROUTING（mangle）** 阶段、即路由决策之前，用 nftables 把目的地址
为 `P` 的包交给 **NFQUEUE**，由用户态决定：

- 承载连接（TCP 源地址 ∈ `carrier4`/`pinhole4` 集合且目的端口 = 承载端口）→
  `accept`，交还内核，进入本地 TCP 监听套接字；
- 其它所有包（任意协议、任意端口，包括发往承载端口的访问者）→ 生成 IPv4 帧，
  经隧道交给客户端，然后 `drop`（绝不让内核产生 RST/ICMP 端口不可达）。

### 3.2 客户端上公网 IP 是本机地址，承载连接会连到自己

客户端若在**主机命名空间**里给 TUN 配置 `P/32`，则内核 `local` 表会把
“目的地址 = P、端口 = 7000”的承载连接也当作本机交付，隧道永远建不起来。
仅靠 `ip rule` 无法覆盖优先级 0 的 `local` 规则。

解决：客户端把 TUN 与公网地址放进一个 **独立的业务网络命名空间**
（默认 `nofrp-biz`）。承载 socket 留在主机命名空间，目的 `P` 在主机命名空间中
不是本地地址，正常经默认路由发往服务端。TUN 文件描述符在业务命名空间中创建，
之后由主机命名空间中的客户端进程读写——fd 与其创建时的命名空间绑定，注入的包
进入业务命名空间的协议栈。

### 3.3 同一个 IP、同一个端口的承载与业务复用

TCP 监听套接字会“吃掉”目的端口上的所有 SYN。要让普通访问者访问 `P:7000`
（与承载端口相同），必须让只有**授权客户端的 SYN** 进入本地监听，其余 SYN
走隧道。识别“首次连接”的机制：

1. 客户端发送一个 UDP **knock** 到 `P:7000`，载荷为
   `client_id | 墙钟毫秒 | 随机 nonce | HMAC-SHA256(token, ...) 前 16 字节`。
2. 服务端在 NFQUEUE 中验证 HMAC、时间窗（±60 s）与 nonce 重放缓存；通过后把
   **观察到的源 IP**（NAT 公网地址）加入 nftables 集合 `pinhole4`（默认 15–30 s），
   并回一个 `KNOCK_ACK`（告知客户端其被观察到的公网端点）。
3. 客户端随后发起 TCP 连接；服务端在 PREROUTING 中按 `ip saddr @pinhole4` 放行
   该源的 SYN 到本地监听。**其它任何源的 SYN 都被当作业务流量转发给客户端**，
   由客户端业务程序（或客户端内核的 RST）应答。
4. 认证成功后，客户端源 IP 被加入 `carrier4`（长超时），承载连接的后续报文
   直接 `accept`，不再经过用户态队列；会话关闭时删除该元素。

这样，承载端口在“承载连接已经建立/正在建立”之外的时间段里对普通访问者完全
等同于一个普通业务端口。限制与边界（同一 NAT 后的访问者、NAT 端口/地址变化）
见 [limitations.md](limitations.md)。

## 4. 服务端数据路径

```
入站业务包：
visitor ─▶ eth0 ─▶ nft prerouting(mangle)
                     ├─ 承载 SYN（源 IP 在 pinhole/carrier 集合）─▶ accept ─▶ TCP :7000
                     └─ 其它 ─▶ NFQUEUE 0 ─▶ userspace
                                              ├─ 校验 IPv4、修正校验和
                                              ├─ 有界发送队列
                                              └─ TLS/TCP 承载 ─▶ client

客户端返回包：
client ─▶ TLS/TCP ─▶ userspace 校验（源地址必须 = P，长度/结构校验）
        ├─ inject_mode=tun：write(注入 TUN) ─▶ 内核转发 ─▶ eth0 ─▶ internet
        └─ inject_mode=raw：sendto(IP_HDRINCL) ─▶ 内核路由 ─▶ eth0 ─▶ internet
```

要点：

- **入站不需要 TUN**：业务包已经在用户态手里，直接封装进隧道。
- **出站必须回到内核**：客户端返回的包要经内核路由、分片、邻居解析后发出，
  因此使用 TUN 注入（默认）或 raw socket 注入。TUN 注入需要 `ip_forward=1`；
  由于注入包的源地址 `P` 是本机地址，需要对该 TUN 关闭 `rp_filter` 并打开
  `accept_local`，否则反向路径过滤会丢弃它们。原始值写入状态文件以便恢复。
- **本机产生的 ICMP 错误**：内核为注入包生成的目的不可达/超时/分片需要等
  ICMP 错误，其目的地址是 `P`（本机），会“消失在服务端”。OUTPUT（mangle）
  上另建一条规则把发往 `P` 的 ICMP 错误也送入 NFQUEUE 1，用户态转发给客户端，
  从而让客户端的 socket 收到这些错误。
- **NFQUEUE 绑定失败/服务端崩溃**：规则表仍在时 NFQUEUE 没有读者，业务包被丢弃
  （fail-closed，不会误暴露给服务端本机协议栈）；服务端重启会重建规则表。
- **GRO/GSO**：默认对捕获接口执行 `ethtool -K <iface> gro off lro off`，避免
  NFQUEUE 收到超过隧道帧上限的聚合包；同时用户态对转发包重算 IP/TCP/UDP 校验和，
  消除网卡 RX 校验和 offload 带来的“校验和为伪值”问题。

## 5. 客户端数据路径

```
业务程序（nofrp-biz 命名空间）
  ├─ 入站：TUN nofrp0 收到原始 IP 包（目的 P）→ 本机 local 表 → 业务 socket
  │         （P/32 配置在 nofrp0 上；rp_filter=0）
  └─ 出站：业务 socket 发包（源 P）
            ├─ ip rule: from P lookup 100  → table 100: default dev nofrp0
            └─ 其它源地址 → main 表 default dev nofrp0（同样源 P）
            → 客户端进程 read(nofrp0) → 隧道 → 服务端
```

客户端主机命名空间：

```
carrier socket（目的 P:7000）→ 正常默认路由 → 家庭网关 → NAT → 公网
```

两条路径在命名空间层面彻底分离：主机命名空间里没有 `P` 的本地地址，业务命名
空间里没有承载 socket。

## 6. 会话与状态机

服务端会话：`WAIT_HELLO → WAIT_AUTH → RUN`。

1. TCP 接受后做 TLS 握手（服务端证书 + 客户端证书指纹固定；TLS 1.3）。
2. 客户端发送 `HELLO`（client_id、MTU、nonce）。
3. 服务端查 `clients.conf`，生成随机 `session_id` 与 32 字节 challenge，发送
   `CHALLENGE`。
4. 客户端计算 `HMAC-SHA256(token, "NOFRP-AUTH-v1" | client_id | session | challenge)`，
   发送 `AUTH`。
5. 服务端常数时间比较；成功则向旧会话发送 `CLOSE(REPLACED)`（若有），把新会话
   置为 `RUN`，加入 `carrier4`，回复 `AUTH_OK`（协商 MTU/心跳/超时/帧上限）。
6. `PING/PONG` 双向保活；超过 `timeout_ms` 无任何帧则断开。
7. 客户端按指数退避（带抖动）重连；NAT 地址/端口变化时重新 knock。

协议细节见 [protocol.md](protocol.md)。

## 7. 方案取舍

| 备选方案 | 否决原因 |
| --- | --- |
| 应用层代理 / 逐端口监听转发 | 违反 IP 层透明性，丢失真实源 IP 与非 TCP/UDP 协议 |
| iptables `REDIRECT`/`TPROXY` | 会把业务 TCP 连接终止到本地 socket，需要按流代理 |
| 在服务端给 TUN 配公网 IP + 路由 | `local` 表优先，入站包不会进入 TUN（已实测） |
| 服务端仅用 `ip rule` 区分承载/业务 | 承载包目的地址是本机地址，仍走 local 表 |
| 客户端不做命名空间隔离 | 承载 IPv4 连接目的地址 = 本机地址，被 `local` 表截获 |
| UDP 承载（无连接端口冲突） | 需自行实现可靠传输/拥塞控制，违背“不重复实现 TCP”的原则 |
| 在 SYN 中携带自定义 TCP 选项识别承载 | 用户态无法在普通 `connect()` 中注入自定义选项；TCP-AO 需要逐 peer 密钥，NAT 后不可用 |
| eBPF `sk_lookup` 分流 | 依赖 cgroup v2/BPF 权限与内核版本，部署面窄 |
| 永久占用承载端口 | 直接放弃“同端口业务”目标，任务明确禁止 |

## 8. 故障与恢复

- 客户端异常退出（SIGKILL/断电）：TUN 随 fd 关闭消失，业务命名空间与策略路由
  保留；状态文件保留。下次启动会检测并删除同名陈旧 TUN（幂等初始化），
  `nofrp_client --cleanup` 可删除命名空间并恢复 sysctl。
- 服务端异常退出：nft 表与注入 TUN 可能残留；业务流量被 fail-closed 丢弃。
  `nofrp_server --cleanup` 读取状态文件恢复 sysctl 并删除表和 TUN；正常退出时
  自动执行同样操作。
- 隧道中断：客户端继续读取 TUN 但直接丢弃（不回注主机网络），因此业务流量
  不会从家庭网络“泄漏”；恢复后自动重连。
- NAT 映射变化：旧承载连接超时，客户端重新 knock（新源地址）并重连。

## 9. 模块与代码结构

```
include/    nofrp.h log.h util.h config.h protocol.h crypto.h transport.h
            tunnel.h tun.h netns.h ipcmd.h queue.h sysctl.h server.h client.h
src/common/ log.c util.c config.c crypto.c protocol.c transport.c tunnel.c
            tun.c netns.c ipcmd.c queue.c sysctl.c
src/server/ main.c server.c
src/client/ main.c client.c
```

- `protocol.c`：唯一实现线格式与 IPv4 工具的地方；单元测试覆盖拆分/合并/非法帧。
- `transport.c`：TCP 与 TLS 的统一字节流接口，便于将来替换承载协议。
- `tunnel.c`：帧读写、有界环形发送队列、背压。
- `queue.c`：libnetfilter_queue 封装（非阻塞 drain）。
- `server.c` / `client.c`：epoll 事件循环与状态机。
