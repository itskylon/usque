# Usque 企业 WARP 使用指南

[返回首页](README.md) · [首次使用](#首次使用) · [启动与停止](#启动与停止) · [Surge 分流](#surge-分流) · [验证连接](#验证连接) · [常见问题](#常见问题)

这份指南适用于 macOS 上的 **Go 命令行版 Usque**。首次使用时在浏览器登录企业账号，之后运行 `socks` 命令即可在本机提供 SOCKS5 代理。应用可以直接指定这个代理，也可以把请求交给 Surge 分流。单独启动 Usque 不会接管整台 Mac 的网络。

已持有 `config-团队名.json` 的用户可以直接跳到[启动与停止](#启动与停止)。下文用 `acme` 和 `git.corp.example.com` 举例，请替换成自己的团队名和获准访问的站点。

## 网络拓扑

[![应用交给 Surge 分流。公司规则或手选 KNGROUP 进入本机 Usque。WARP 分别承载 Gateway DNS 查询与企业站点连接。](_docs/surge-warp.svg)](_docs/surge-warp.svg)

| 请求如何匹配 | 实际出口 |
| --- | --- |
| 公司域名命中 `Company.list`，规则指定 `KNGROUP` | `KNGROUP → WARP · SOCKS5 → 127.0.0.1:11088 → Usque → WARP` |
| 命中 `🔰 Proxy`，手动选了 `KNGROUP` | 同样走企业 WARP，包括其他引用这个组的请求 |
| 命中 `🔰 Proxy`，选了订阅节点或普通 `Auto` 节点 | 走所选节点，独立的公司规则保持原出口 |
| 命中 `DIRECT` | Surge 交给系统网络，不经过这个 SOCKS5 端口 |

图中虚线是域名查询。收到域名后，Usque 经 WARP 查询企业 Gateway DNS，拿到地址后再经 WARP 连接目标站点。网站数据不会转发给 DNS 解析器。

## 首次使用

### 编译本仓库

需要能访问此仓库的 GitHub 账号、Go 1.26.3 或更高版本，以及带 Swift 编译器的 Xcode Command Line Tools。可先执行 `go version` 和 `xcrun --find swiftc`。缺少命令行工具时，执行 `xcode-select --install`。

```sh
git clone https://github.com/itskylon/usque.git
cd usque
CGO_ENABLED=0 go build -ldflags="-s -w" -o usque .
./usque --help
```

确认帮助中有 `login`、`stop` 和 `restart`。如果已经克隆，请在已有项目目录中编译。上游发布的二进制文件可能没有这些命令。

### 登录企业账号

在 Mac 桌面的终端运行。团队名取自登录域名的第一段，例如 `acme.cloudflareaccess.com` 对应 `acme`。

```sh
./usque login acme
```

1. 阅读终端中的注册提示和服务条款，同意后输入 `y`。
2. 在弹出的浏览器窗口完成组织认证。登录窗口限时 5 分钟，无需手动复制 JWT，也无需安装 Cloudflare One Client。
3. 返回终端，等到出现 `Zero Trust organization verified` 和 `Config saved to config-acme.json`。仅看到浏览器的 Success 页面还不能确认设备注册完成。
4. 检查刚生成的企业配置。下面的命令只显示账号类型和组织名。

```sh
./usque -c config-acme.json account info | grep -E '^(Type|Organization):'
```

确认 `Type` 为 `team`，并核对返回的组织名。后续启动也要带上同一个 `-c`。省略时默认读取当前目录的 `config.json`，可能是个人账号。

> [!IMPORTANT]
> 配置文件含设备私钥和访问令牌，请保留在本机并限制为本人可读写。不要上传配置、登录回调链接或完整账号输出。登录命令会注册新设备，不会覆盖已有文件。需要另外注册时可用 `./usque login acme -c config-acme-2.json`。

## 启动与停止

在项目目录中启动代理。只绑定本机回环地址，端口与 Surge 保持一致。

```sh
./usque -c config-acme.json socks -b 127.0.0.1 -p 11088
```

这条命令在前台运行。保留终端窗口，另开终端进入项目目录执行检查或管理命令。已在后台运行的实例无需重复启动。

| 目的 | 命令 |
| --- | --- |
| 查看端口和进程 | `lsof -nP -iTCP:11088 -sTCP:LISTEN` |
| 重启正在运行的代理 | `./usque restart -p 11088` |
| 停止代理 | `./usque stop -p 11088` |
| 按配置选择实例 | `./usque -c config-acme.json restart` |

`stop` 和 `restart` 支持 macOS 与 Linux，须由启动服务的同一系统用户执行。只有一个可管理实例时可省略 `-p`，有多个时可结合 `-p`、`-c` 或 `--pid` 定位。重启会断开已有连接，沿用原参数并重新读取配置与企业 DNS 策略。**已停止的代理要用上面的 `socks` 命令重新启动。**

## Surge 分流

如果已经有 `KNGROUP` 和公司规则，只需核对代理地址及端口。下方是配置片段，请按节合并到现有配置，避免重复定义同名节点或组。

```ini
[Proxy]
WARP · SOCKS5 = socks5, 127.0.0.1, 11088

[Proxy Group]
KNGROUP = select, "WARP · SOCKS5"

[Rule]
DOMAIN-SUFFIX,corp.example.com,KNGROUP
```

- **公司域名**可用示例中的后缀规则，也可沿用已有的 `Company.list` 规则并指向 `KNGROUP`。采用规则模式，将公司规则放在可能提前匹配的通用规则和 `FINAL` 之前。仅配置 WARP 出口时，Usque 停止后该组不会自动改走直连。
- 要让**普通代理**也能选 WARP，在现有 `🔰 Proxy` 组的 `select,` 后加入 `"KNGROUP",`，保留 Auto、原有节点和过滤条件。`include-all-proxies=true` 不会自动把其他策略组加入候选。只想让公司流量走 WARP 时，普通代理保持选中非 WARP 节点。
- 要让**应用遵循分流规则**，请启用 Surge 的系统代理，或在应用中指定 Surge 监听端口。若应用直接指定 Usque 的 `11088`，请求会绕过 Surge 的规则匹配。

### 企业 DNS 如何生效

用浏览器登录生成的企业配置启动 `socks`、`http-proxy`、`l4-socks` 或 `l4-http-proxy` 时，Usque 会校验设备和组织，读取当前策略中的 Gateway 名称及可用地址。启动日志中可见 `Zero Trust DNS: Cloudflare Gateway`。组织修改策略后，重启代理即可重新获取。

- 自动模式下，DNS over HTTPS（DoH）经 WARP 发送，不改 macOS 系统 DNS。策略缺失或无效会阻止启动。目标域名查询失败时不会改用公共 DNS 重试。
- 客户端须把**域名**交给代理。若客户端已解析成 IP，Usque 会直接连接这个 IP。使用 curl 时选 `socks5h://`。
- 显式指定 `-d` 或启用 `-l` 会覆盖自动策略。企业配置通常保持默认即可。

## 验证连接

先查上面的监听端口，再分别验证 Usque 和 Surge。把第一行的主机名换成实际站点，以下命令在同一个终端中执行。

```sh
HOST=git.corp.example.com
curl -q --noproxy '' --proxy socks5h://127.0.0.1:11088 \
  --connect-timeout 6 --max-time 20 -sS -o /dev/null \
  -w 'HTTP %{http_code}  total %{time_total}s\n' "https://$HOST/"
```

再用 Surge 自带的命令检查规则和实际请求。最后一行不指定策略，便于验证规则能否自动选中正确出口。

```sh
SC=/Applications/Surge.app/Contents/Applications/surge-cli
"$SC" policy-group get KNGROUP
"$SC" rule explain "$HOST"
"$SC" http probe "https://$HOST/"
```

公司站点预期走 `KNGROUP → WARP · SOCKS5`。HTTP 200 或跳到预期登录页的 302 说明站点已响应。最后在浏览器登录并打开实际项目，确认业务权限。Surge 的探测使用 HEAD，个别站点只接受 GET。

## 常见问题

| 现象 | 先检查什么 |
| --- | --- |
| `Type: free` 或找不到 `config.json` | 核对当前目录和 `-c` 路径。企业浏览器登录使用 `login 团队名`，普通 `register` 默认注册个人账号。 |
| `no running Usque instance matches` | 用 `lsof` 检查端口。无监听就用 `socks` 启动。若有监听，核对进程、系统用户、端口和版本。旧实例需先用新版启动一次。若日志有 `Local stop/restart unavailable`，检查用户缓存目录权限。 |
| `address already in use` | 检查占用者。已运行的目标实例可直接复用。若改端口，同步更新 Surge 的 SOCKS5 节点。 |
| Proxy 菜单里找不到 KNGROUP | 检查当前生效的 `🔰 Proxy` 组是否显式包含 `"KNGROUP"`。单独定义 KNGROUP 只会创建这个组。 |
| Usque 能访问，Surge 不能 | 对照 `rule explain` 的命中规则、最终节点和端口，检查是否有优先匹配的其他规则。 |
| HTTP 403 或登录反复跳转 | 检查企业账号、Gateway DNS 启动日志、客户端是否传递域名，以及浏览器登录状态。若仍失败，请组织管理员核对设备策略和站点访问权限。 |

更多用法见[英文命令参考](README.md#usage)。实现可参阅[浏览器登录](cmd/login.go)、[策略获取](api/registration.go)、[域名解析](internal/gateway.go)和[进程控制](cmd/control_unix.go)。
