# Usque 企业 WARP 使用指南

[返回首页](README.md) · [首次使用](#首次使用) · [启动与停止](#启动与停止) · [代理设置](#代理设置) · [验证连接](#验证连接) · [常见问题](#常见问题)

这份指南适用于 macOS 上的 **Go 命令行版 Usque**。首次使用时在浏览器登录企业账号，之后运行 `socks` 命令即可在本机提供 SOCKS5 代理。只有使用这个代理的应用请求才会通过 WARP。运行这条命令不会更改 macOS 系统代理。

已持有 `config-团队名.json` 的用户可以直接跳到[启动与停止](#启动与停止)。下文用 `acme` 和 `git.corp.example.com` 举例，请替换成自己的团队名和获准访问的站点。

## 网络拓扑

[![应用将域名交给本机 Usque。Usque 通过 WARP 查询企业 DNS，再连接目标站点。](_docs/usque-warp.svg)](_docs/usque-warp.svg)

应用通过 SOCKS5 把目标域名交给 Usque。Usque 先通过 WARP 向企业 Gateway DNS 查询地址（虚线），再通过同一条隧道连接目标站点（实线）。网站数据不会经过 DNS 解析器。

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

在项目目录中执行以下命令，让代理只监听本机的 `127.0.0.1:11088`。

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

## 代理设置

在需要访问企业站点的应用里打开代理设置，填入以下参数。

| 设置项 | 值 |
| --- | --- |
| 代理类型 | SOCKS5 |
| 服务器 | `127.0.0.1` |
| 端口 | `11088`，与启动时的 `-p` 一致 |
| 通过代理解析域名（远程 DNS） | 开启，让 Usque 收到原始域名 |

如果应用接受代理 URL 且支持 `socks5h`，可直接填入 `socks5h://127.0.0.1:11088`。末尾的 `h` 表示由代理解析主机名。

### 企业 DNS 如何生效

用浏览器登录生成的企业配置启动 `socks`、`http-proxy`、`l4-socks` 或 `l4-http-proxy` 时，Usque 会校验设备和组织，读取当前策略中的 Gateway 名称及可用地址。启动日志中可见 `Zero Trust DNS: Cloudflare Gateway`。组织修改策略后，重启代理即可重新获取。

- 自动模式下，DNS over HTTPS（DoH）经 WARP 发送，不改 macOS 系统 DNS。策略缺失或无效会阻止启动。目标域名查询失败时不会改用公共 DNS 重试。
- 客户端须把**域名**交给代理。若客户端已解析成 IP，Usque 会直接连接这个 IP。
- 显式指定 `-d` 或启用 `-l` 会覆盖自动策略。企业配置通常保持默认即可。

## 验证连接

确认端口正在监听后，把 `HOST` 换成你有权访问的站点域名，在同一个终端执行以下命令。

```sh
HOST=git.corp.example.com
curl -q --noproxy '' --proxy socks5h://127.0.0.1:11088 \
  --connect-timeout 6 --max-time 20 -sS -o /dev/null \
  -w 'HTTP %{http_code}  total %{time_total}s\n' "https://$HOST/"
```

HTTP 200 表示请求成功。若返回 302，请在使用同一代理的浏览器中确认是否跳转到预期的登录页。完成登录后打开实际项目，核实访问权限。

## 常见问题

| 现象 | 先检查什么 |
| --- | --- |
| `Type: free` 或找不到 `config.json` | 核对当前目录和 `-c` 路径。企业浏览器登录使用 `login 团队名`，普通 `register` 默认注册个人账号。 |
| `no running Usque instance matches` | 用 `lsof` 检查端口。无监听就用 `socks` 启动。若有监听，核对进程、系统用户、端口和版本。旧实例需先用新版启动一次。若日志有 `Local stop/restart unavailable`，检查用户缓存目录权限。 |
| `address already in use` | 检查占用者。已运行的目标实例可直接复用。若改端口，同步更新应用中的代理端口。 |
| curl 测试成功，应用打不开站点 | 核对应用的 SOCKS5 地址和端口，确认已开启远程 DNS，且目标站点不在代理例外列表中。 |
| HTTP 403 或登录反复跳转 | 检查企业账号、Gateway DNS 启动日志、客户端是否传递域名，以及浏览器登录状态。若仍失败，请组织管理员核对设备策略和站点访问权限。 |

更多用法见[英文命令参考](README.md#usage)。实现可参阅[浏览器登录](cmd/login.go)、[策略获取](api/registration.go)、[域名解析](internal/gateway.go)和[进程控制](cmd/control_unix.go)。
