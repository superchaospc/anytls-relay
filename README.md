# AnyTLS Relay 一键部署脚本

> One-click AnyTLS deployment for direct VPS egress and fixed authenticated SOCKS5 relay lines.

[![Tests](https://github.com/superchaospc/anytls-relay/actions/workflows/test.yml/badge.svg)](https://github.com/superchaospc/anytls-relay/actions/workflows/test.yml)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

在一台 Linux VPS 上部署 **AnyTLS + 正式 ACME 证书**。每条线路使用独立端口，并固定映射到 VPS 直连出口或一个带认证的 SOCKS5 出口。脚本提供配置校验、原子替换、失败回滚、防火墙管理、证书续期、订阅和二维码。

> 本项目只提供部署工具，不包含服务器、域名、代理账号或任何网络服务。

## 功能

- 单个 sing-box 进程承载多个 AnyTLS 入站
- 每个端口固定对应一个 VPS 直连或 SOCKS5 出口
- Let's Encrypt HTTP-01 ECC 证书和 systemd 自动续期
- 添加、修改、删除线路，支持密码轮换
- 候选配置先经 `sing-box check`，重启失败自动回滚
- UFW、firewalld、nftables、iptables 精确端口管理
- AnyTLS 分享链接、Base64 订阅和终端二维码
- 状态、证书、DNS、防火墙和服务日志诊断
- sing-box 固定版本、固定 SHA-256 下载验证

## 客户端兼容性

| 客户端 | AnyTLS |
| --- | --- |
| Shadowrocket 2.2.64+ | 支持 |
| NekoBox for Android 1.3.8+ | 支持 |
| v2rayN 7.14.0+，使用 sing-box 1.12+ | 支持 |
| v2rayNG / Xray-core | **不支持** |

本项目使用标准 TLS，不启用 `insecure=1`，也不使用 AnyTLS + REALITY，因此兼容性优先。

## 系统要求

- Debian 12
- Ubuntu 22.04 / 24.04
- AlmaLinux 9 / Rocky Linux 9
- `x86_64` 或 `aarch64`
- root、systemd，以及可访问 GitHub 和 Let's Encrypt 的网络
- 一个已经解析到 VPS 的域名

脚本不会执行整机 `upgrade`。它只安装 `ca-certificates`、`curl`、`python3`、`openssl`、`tar`、`iproute2/iproute`、`socat` 和 `qrencode`。

## DNS 与端口前提

1. 给域名添加指向 VPS 公网地址的 **A/AAAA** 记录。
2. 等待公共 DNS 生效；脚本会校验解析结果与 VPS 公网 IP 是否相交。
3. 首次申请证书时，**TCP 80** 必须空闲并能从互联网访问。
4. 在云厂商安全组中放行 TCP 80，以及准备使用的每个 AnyTLS TCP 端口。

脚本不会擅自停止 Nginx、Caddy 或 Apache。如果 TCP 80 已被占用，HTTP-01 会停止并提示你处理。

## 快速开始

```bash
curl -fsSL https://raw.githubusercontent.com/superchaospc/anytls-relay/main/anytls_deploy.sh -o /root/anytls_deploy.sh
chmod +x /root/anytls_deploy.sh
/root/anytls_deploy.sh
```

生产环境建议锁定到 v1.0.0：

```bash
curl -fsSL https://raw.githubusercontent.com/superchaospc/anytls-relay/v1.0.0/anytls_deploy.sh -o /root/anytls_deploy.sh
chmod +x /root/anytls_deploy.sh
/root/anytls_deploy.sh
```

首次运行选择 `1) 全新安装`，依次输入域名、ACME 邮箱、线路名称、端口和出口类型。

## 菜单

```text
1) 全新安装
2) 添加 VPS 直连线路
3) 添加 SOCKS5 中转线路
4) 查看线路
5) 修改线路
6) 删除线路
7) 查看状态
8) 排错诊断
9) 更新 sing-box
10) 测试证书续期
11) 卸载
0) 退出
```

### VPS 直连

客户端连接 `域名:端口`，流量直接使用 VPS 公网出口。每条线路会生成独立随机密码。

### SOCKS5 中转

输入完整的认证 URL：

```text
socks5://username:password@host:1080
```

用户名和密码中的 `@`、`:` 等字符需要百分号编码，例如 `p%40ss`。脚本拒绝匿名 SOCKS5、非法端口和控制字符。

## 客户端文件

- `/root/anytls_nodes.txt`：线路与完整分享链接
- `/root/anytls_subscription.txt`：Base64 订阅
- `/etc/anytls-relay/state.json`：权威状态
- `/etc/sing-box/config.json`：生成的 sing-box 配置

这些文件包含密码，权限均为 `600`。普通线路列表只显示脱敏密码；通过凭据显示操作才打印完整链接和二维码。

## 证书

证书位于：

```text
/etc/anytls-relay/tls/fullchain.pem
/etc/anytls-relay/tls/private.key
```

`anytls-relay-cert-renew.timer` 每天检查续期，并加入最多一小时的随机延迟。新证书会先校验有效期，再原子替换并重载 sing-box。

```bash
systemctl status anytls-relay-cert-renew.timer
systemctl start anytls-relay-cert-renew.service
```

## 安装后验证

```bash
systemctl status sing-box --no-pager
sing-box check -c /etc/sing-box/config.json
ss -ltnp | grep sing-box
openssl s_client -connect your.domain:443 -servername your.domain </dev/null
```

最后必须在 Shadowrocket、NekoBox 或 v2rayN/sing-box 中导入实际链接，检查出口 IP，并打开证书链较大的 HTTPS 网站验证真实流量。

## 更新

菜单 `9` 只安装脚本内已记录 SHA-256 的 sing-box 版本。新二进制无法启动或无法读取现有配置时会恢复旧版本。覆盖下载新版 `anytls_deploy.sh` 不会删除现有状态。

## 卸载

选择菜单 `11` 并输入 `UNINSTALL`。脚本只删除本项目的服务、证书、状态、sing-box 二进制及已记录的防火墙规则，不卸载系统依赖，也不清空防火墙表。

## 故障排查

- **域名校验失败**：使用公共 DNS 查询 A/AAAA，确认指向这台 VPS，而不是旧地址或 CDN。
- **证书申请失败**：确认 TCP 80 没有进程占用，系统防火墙和云安全组都允许访问。
- **客户端握手失败**：确认 SNI 为证书域名，系统时间正确，没有开启跳过证书验证。
- **SOCKS5 线路无出口**：检查地址、认证信息和 VPS 到 SOCKS5 服务器的 TCP 可达性。
- **服务启动失败**：运行菜单 `8`，再看 `journalctl -u sing-box --since '10 minutes ago'`。
- **端口外网不通**：本机防火墙放行不等于云安全组已放行，两处都要检查。

## 安全说明

- 下载不使用 `curl | bash`，核心和 ACME 源码包均固定版本并校验 SHA-256。
- 密码由 Python `secrets` 生成，状态、配置、证书私钥和订阅使用 `600`。
- 防火墙只撤销脚本自己记录的精确规则，不覆盖 `/etc/nftables.conf`。
- sing-box 配置变更采用“候选文件 → 校验 → 备份 → 原子替换 → 健康检查 → 回滚”。
- SOCKS5 出口运营方仍能观察出口流量元数据；请使用可信服务。

## 架构

```text
Client :443  ──AnyTLS──> sing-box inbound A ──> VPS direct
Client :8443 ──AnyTLS──> sing-box inbound B ──> SOCKS5 JP
Client :9443 ──AnyTLS──> sing-box inbound C ──> SOCKS5 US
```

详细设计见 [docs/architecture.md](docs/architecture.md)。

## 免责声明

本项目仅用于合法的网络运维、隐私保护、协议研究和远程访问。使用者必须遵守所在地法律法规和上游服务条款，并自行承担使用后果。作者不对滥用、配置错误、数据丢失或服务中断负责。

## License

MIT
