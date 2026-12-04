# 开发日志

记录 NoFRP 从零到可运行系统的实际开发过程、遇到的关键问题与修复。测试结果见
[testing.md](testing.md)。

## 阶段一：环境探测与可行性验证

宿主是受限容器：初始网络命名空间只有 `CAP_NET_RAW`，没有 `CAP_NET_ADMIN`，
`/dev/net/tun` 不存在，`ip link add` 与 `ip_forward` 均失败。为了仍然能进行
真实的内核级测试，验证并采用了如下方案（同样适用于无特权 CI）：

- `unshare -Urnm` 创建私有 user+mount+network namespace，获得该命名空间内的
  完整 capabilities（实测 `CapEff=0x1ffffffffff`）；
- 从私有 tmpfs（`mount -t tmpfs -o dev`）提供 `/dev/net/tun` 设备节点，
  因为非初始 user namespace 内不允许 `mknod` 字符设备；
- 用 `unshare -n sleep` + bind mount 自建 netns（`ip netns add` 在受限容器里
  会失败），测试时用 `nsenter --net=...` 而不是 `ip netns exec`（后者会额外
  unshare mount namespace，导致私有 `/run/netns` 不可见）。

验证过的事实：TUNSETIFF 在 user namespace 拥有的 netns 中可用；veth、bridge、
nftables、masquerade、NFQUEUE、netem 均可用。

## 阶段二：架构与最小原型

按“服务端 NFQUEUE 截获 + 客户端 netns/TUN”实现。先打通：TCP 承载、TLS、
HELLO/CHALLENGE/AUTH、IPV4 帧双向、客户端 netns 配置。随后加入：
UDP knock + nft pinhole（同 IP 同端口）、`carrier4` 快速路径、服务端 TUN 注入、
ICMP 错误转发、心跳/重连、状态文件与 cleanup。

## 阶段三：调试中定位并修复的缺陷

以下缺陷都是通过真实数据包路径或日志发现的，不是纸面推演：

1. **TUN MTU 设置失败（EINVAL）**：`SIOCSIFMTU` 发在 TUN 字符设备 fd 上，
   TUN 驱动只处理 TUNSETIFF 等 ioctl。改为用 `AF_INET` socket + `ifr_name`
   设置 MTU。
2. **clients.conf 解析错误**：测试文件写成 `id name token`，解析器按
   `id token name` 读取。统一为 `id token [name]` 并更新文档/示例。
3. **NFQUEUE 阻塞事件循环**：libnetfilter_queue 的 socket 默认阻塞，
   `nfq_drain` 在读完第一个包后阻塞在 `recv`，导致监听套接字事件永远不被处理：
   `ss` 显示 Recv-Q=2，客户端 TLS 超时。修复：`nfq_open` 后设置 `O_NONBLOCK`。
4. **epoll_ctl EBADF**：`struct session` 里同时有独立的 `struct transport tr`
   和 `tunnel.tr`，epoll 注册的是未初始化的前者。统一使用 `sess->tun.tr.fd`。
5. **HELLO 永远发不出去**：`tunnel_send` 用 24 字节栈缓冲调用
   `nofrp_frame_encode`，而该函数要求容量 ≥ 24+载荷，返回 -1。新增
   `nofrp_frame_encode_hdr()` 只编码头部。
6. **UDP 业务回包 ENETUNREACH**：业务命名空间只有 `from P` 的策略路由，
   未绑定源地址的 UDP 回包没有可用路由。增加 main 表 `default dev nofrp0`，
   让源地址按出接口自动选为 `P`。
7. **`ip addr add P/32` 返回 ENOENT 但地址已生效**（userns+TUN 的 iproute2
   行为）：改为执行后读取 `ip -o -4 addr show` 验证地址确实存在，避免误判失败。
8. **校验和修复字节序错误**：`csum_fold` 返回主机序，写回包时未 `htons`，
   单元测试的固定向量立即暴露。另修正 UDP 校验和为 0 表示“禁用”的语义。
9. **客户端重启后 TUN EBUSY**：崩溃留下的同名 TUN 未清理。启动时检测并删除
   同名陈旧 TUN（幂等初始化），同时保留状态文件中的 `created` 语义，使
   `--cleanup` 仍知道命名空间归 NoFRP 所有。
10. **测试编排问题**：`wait` 会等待 netns holder 的 `sleep 3600`；客户端优雅
    退出会删除命名空间，使 echo 进程留在无名的旧命名空间中。测试改为按 PID
    wait，并在每次客户端重建后重启 echo 服务。
11. **CLOSE 被当作协议违规**：客户端收到 CLOSE 帧后 `tunnel_read` 返回 -2，
    日志写成 protocol violation。加入 `server_closed` 标志，区分正常关闭。
12. **RX offload / GRO**：为兼容真实网卡，服务端默认关闭 GRO/LRO，并在注入前
    重算校验和（`fix_checksums`）。veth 上默认设置下 100 MiB TCP 传输无丢包，
    但该保护对物理网卡是必要的。

## 阶段四：测试扩展

- 单元测试：从 0 到 321 项断言（协议拆分、控制帧、HMAC 向量、IPv4 校验和、
  配置、tunnel 流）。
- 集成测试：11 → 30 → 40 → 41 项，新增未授权客户端、协议级负向用例（独立
  Python 实现）、SIGKILL 恢复、cleanup、NAT 地址变化、泄漏检查、raw 注入、
  明文模式、吞吐/时延、netem 广域网模拟、20 秒稳定性。
- 性能基准暴露了无节流 UDP 突发的真实丢包（42%），如实记录在性能报告与限制
  文档中，而不是通过降低测试强度来“通过”。

## 阶段五：交付整理

补充配置示例、systemd 单元、证书/部署/清理脚本、部署与安全文档，并做最终的
全量构建与测试回归。
