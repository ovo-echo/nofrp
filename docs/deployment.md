# 部署指南

## 1. 环境要求

| 项 | 要求 |
| --- | --- |
| 内核 | Linux ≥ 4.15（实测 7.3.6），TUN、nf_tables、NFQUEUE、network namespace；所用系统调用（TUNSETIFF、NFQUEUE、setns、signalfd、timerfd、getrandom）在 4.15 均已存在，但未在 4.15 实机验证 |
| 架构 | x86_64 实测；ARM64 未单独验证（代码无架构相关汇编，理论上可移植） |
| 编译 | GCC/Clang（C11）、GNU make、Linux 头文件、OpenSSL 开发包、libnetfilter_queue 开发包 |
| 运行 | `ip`（iproute2）、`nft`（nftables ≥ 0.9，set timeout 语法）、`ethtool`（建议）、OpenSSL ≥ 1.1.1 |
| 测试 | Python 3、OpenSSL 命令行、tcpdump、util-linux（nsenter）、tc/netem、openssl |
| 权限 | 服务端：root 或 CAP_NET_ADMIN/CAP_NET_RAW；客户端：root 或 CAP_SYS_ADMIN/CAP_NET_ADMIN/CAP_NET_RAW |
| 地址 | 仅 IPv4；服务端需要一个直接配置在接口上的公网 IPv4（或见第 8 节） |

依赖安装示例：

```bash
# Debian / Ubuntu
apt install build-essential libssl-dev libnetfilter-queue-dev iproute2 nftables ethtool openssl
# Arch
pacman -S base-devel openssl libnetfilter_queue iproute2 nftables ethtool
```

## 2. 构建与安装

```bash
make                 # 生成 nofrp_server 与 nofrp_client
make test            # 单元测试（321 项断言）
sudo scripts/setup-server.sh --install    # 可选：安装二进制/示例配置/systemd 单元
sudo scripts/setup-client.sh --install
```

`make install` 只安装二进制与示例配置；`scripts/setup-*.sh --install` 额外安装
systemd 单元，并执行完整的运行前检查。

## 3. 公网服务端

### 3.1 证书与客户端凭据

```bash
sudo scripts/gen-certs.sh /etc/nofrp/tls
# 记下输出的 SHA-256 指纹，客户端需要固定它
# 如果改用 tls_ca 而不是指纹固定，证书必须包含客户端连接时使用的 DNS 名或 IP SAN。
sudo sh -c 'echo "1 $(openssl rand -hex 32) client1" > /etc/nofrp/clients.conf'
sudo chmod 600 /etc/nofrp/clients.conf
```

`clients.conf` 每行：`<client_id> <64位十六进制token> [名称]`。

### 3.2 配置

```bash
sudo cp configs/server.example.conf /etc/nofrp/server.conf
sudo chmod 600 /etc/nofrp/server.conf
# 必改：listen_addr / public_ip / iface / cert_file / key_file
# 可选：listen_port、manage_ports、inject_mode、heartbeat/timeout
sudo nofrp_server --config /etc/nofrp/server.conf --check
sudo nofrp_server --config /etc/nofrp/server.conf --dry-run   # 查看将执行的网络修改
```

### 3.3 启动与验证

```bash
sudo systemctl enable --now nofrp-server
# 或前台运行：
sudo nofrp_server --config /etc/nofrp/server.conf

ss -ltnp | grep 7000                 # 承载监听
sudo nft list table ip nofrp         # 规则表
sudo sysctl net.ipv4.ip_forward      # inject_mode=tun 时应为 1
tail -f /var/log/syslog | grep nofrp # 或 journalctl -u nofrp-server -f
```

服务端会自动：安装 nft 表、创建注入 TUN（tun 模式）、打开 `ip_forward`、设置
注入 TUN 的 `rp_filter`/`accept_local`，并把原始值写入
`/run/nofrp/server.state`；正常退出时恢复。

### 3.4 防火墙与云安全组

- **NAT/家庭路由器**：客户端只需出站访问服务端的承载端口，不需要任何入站映射。
- **服务端本机防火墙**：NoFRP 自己管理 `ip nofrp` 表；若还有其它防火墙，请确保
  它允许承载端口、以及需要转发的业务端口到达本机（NoFRP 在 PREROUTING 截获，
  但上游的 drop 规则会先丢弃）。
- **云平台安全组/安全列表**：即使 NoFRP 不需要逐端口映射，云安全组仍然按端口
  过滤入站流量。要支持“任意业务端口”，需在安全组放行所需的 TCP/UDP 端口范围，
  或（仅测试环境）放行全部入站。承载端口必须同时放行 **TCP（承载）与 UDP（knock）**。
- `manage_ports`（默认 22）保持本地交付，便于 SSH 管理；不要把它改成承载端口。
- 云平台的源地址校验（anti-spoofing）允许实例使用自己绑定的公网 IP 作为源地址，
  NoFRP 注入的返回包源地址正是该 IP，因此不会被丢弃。不要额外配置不属于该实例的
  源地址前缀（`allowed_srcs`）。

## 4. 内网客户端

```bash
sudo cp configs/client.example.conf /etc/nofrp/client.conf
sudo chmod 600 /etc/nofrp/client.conf
# 必改：server_host / public_ip / client_id / token / tls_fingerprint
sudo nofrp_client --config /etc/nofrp/client.conf --check
sudo systemctl enable --now nofrp-client
```

验证：

```bash
sudo nofrp_client exec --config /etc/nofrp/client.conf -- ip -4 addr show nofrp0
sudo nofrp_client exec --config /etc/nofrp/client.conf -- ip route
sudo nofrp_client exec --config /etc/nofrp/client.conf -- ip rule
```

业务程序必须运行在 `nofrp-biz` 命名空间中：

```bash
# SSH
sudo nofrp_client exec --config /etc/nofrp/client.conf -- /usr/sbin/sshd -D
# HTTP
sudo nofrp_client exec --config /etc/nofrp/client.conf -- python3 -m http.server 8080
# 任意程序
sudo nofrp_client exec --config /etc/nofrp/client.conf -- bash
```

也可以让 systemd 服务加入该命名空间（`NetworkNamespacePath=/run/netns/nofrp-biz`），
或直接在命名空间内启动业务单元的 `ExecStart`（`ip netns exec` 等价方式）。

## 5. systemd

仓库提供 `contrib/nofrp-server.service` 与 `contrib/nofrp-client.service`：

- 使用 `Restart=on-failure`、`KillSignal=SIGTERM`；
- `ExecStopPost` 调用 `--cleanup`，即使主进程被 SIGKILL 也能恢复网络配置；
- 限制地址族与文件系统写入范围。

```bash
sudo install -m 0644 contrib/nofrp-server.service /usr/lib/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now nofrp-server
```

## 6. 从公网验证

在没有 NoFRP 的第三方主机（或手机热点）上：

```bash
nc -vz <PUBLIC_IP> 7000        # 承载端口同时也是业务端口
curl -v http://<PUBLIC_IP>:8080/
ping <PUBLIC_IP>
```

客户端业务程序应看到访问者的真实公网地址；`tcpdump -ni any host <PUBLIC_IP>`
在客户端业务命名空间中可观察原始包（源地址为访问者）。

## 7. 升级与卸载

```bash
sudo systemctl stop nofrp-server nofrp-client
sudo scripts/cleanup.sh both     # 恢复网络状态（幂等）
sudo make install                # 或 scripts/setup-*.sh --install
rm -f /etc/nofrp/*.conf /etc/nofrp/clients.conf
rm -rf /run/nofrp
```

## 8. 云服务器与 1:1 NAT

v1 要求公网 IP 直接配置在服务端接口上。若云平台提供的是 1:1 NAT（实例网卡上是
私网地址，公网 IP 由平台 DNAT/SNAT），实例收到的业务包目的地址是私网地址，
NoFRP 的 `public_ip` 截获规则不会命中。可选变通方案（均需额外配置）：

1. 在实例上把公网 IP 以 `/32` 配置到 `lo`（部分平台允许，需关闭源地址校验）；
2. 在云平台把公网 IP 直接路由/绑定到实例（非 NAT 模式）；
3. 等待/实现 v1 之后的地址改写模式（入站 dst 改写、出站 src 改写）。

集成测试环境使用直接绑定的公网地址，未覆盖云 1:1 NAT。

## 9. 排障

| 现象 | 排查方向 |
| --- | --- |
| 客户端反复 "TLS handshake timed out" | 承载端口 TCP 未放行；服务端未监听；SNAT 丢包；`knock` 未到达（UDP 未放行） |
| `authentication rejected` | token / client_id 不匹配；时钟偏差 >60 s；clients.conf 权限 |
| 隧道建立但业务不通 | `inject_mode=tun` 时 `ip_forward`、`rp_filter`、`accept_local`；服务端 nft 表是否存在；业务程序是否在业务命名空间 |
| 业务程序收不到连接 | 程序是否绑定 `0.0.0.0` 或 `P`；是否运行在 `nofrp-biz` |
| 只有部分端口不通 | 云安全组；`manage_ports` 误配置；上游防火墙 |
| 大包不通/吞吐低 | MTU 配置；`ethtool -K <iface> gro off lro off`；路径 MTU |
| `--cleanup` 找不到状态文件 | 状态文件被删除；可直接删除 nft 表与 TUN，或重跑服务端启动时的幂等初始化 |

## 10. 运行目录与文件

| 路径 | 用途 |
| --- | --- |
| `/etc/nofrp/server.conf`、`client.conf` | 配置（0600） |
| `/etc/nofrp/clients.conf` | 客户端 id/token（0600） |
| `/etc/nofrp/tls/` | 服务端证书与私钥（目录 0700） |
| `/run/nofrp/*.state` | 崩溃恢复状态 |
| `/run/netns/nofrp-biz` | 业务命名空间（客户端） |
| `/run/nofrp/*.nft.*` | 临时 nft 规则文件（启动时自动删除） |
