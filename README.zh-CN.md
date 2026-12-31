# Usque 企业 WARP 使用指南

[返回首页](README.md) · [首次使用](#首次使用) · [启动与停止](#启动与停止) · [Surge](#surge) · [Clash](#clash) · [应用单独接入](#应用单独接入) · [验证连接](#验证连接) · [常见问题](#常见问题)

这份指南适用于 macOS 上的 **Go 命令行版 Usque**。首次使用时在浏览器登录企业账号，之后运行 `socks` 提供本机 SOCKS5 代理。可以用 **Surge / Clash** 按域名分流，也可以让单个应用直接连接 Usque。`socks` 命令不会更改 macOS 系统代理。

已持有 `config-团队名.json` 的用户可以直接跳到[启动与停止](#启动与停止)。下文用 `acme` 和 `git.corp.example.com` 举例，请替换成自己的团队名和获准访问的站点。

## 网络拓扑

[![Surge / Clash 将企业域名交给企业代理组，经本机 Usque 和 WARP 访问企业站点。普通代理组可选择订阅节点或企业代理。](_docs/usque-warp.svg)](_docs/usque-warp.svg)

| 匹配的规则 | 请求怎么走 |
| --- | --- |
| 企业域名，例如 `git.corp.example.com` | `企业代理 → WARP-SOCKS5 → 本机 Usque → WARP`，不受普通代理组选择的影响 |
| 普通代理规则指定 `Proxy` | 使用组内选中的节点。若加入并选中「企业代理」，这些请求也会走 WARP |
| 直连规则指定 `DIRECT` | 使用系统网络，不经过本机 Usque |

图中的虚线表示域名查询。收到域名后，Usque 通过 WARP 向 Gateway DNS 查询地址，再通过同一条隧道连接企业站点。网站数据不会经过 DNS 解析器。

## 首次使用

### 编译本仓库

需要能访问此仓库的 GitHub 账号、Go 1.26.3 或更高版本，以及带 Swift 编译器的 Xcode Command Line Tools。可先执行 `go version` 和 `xcrun --find swiftc`。缺少命令行工具时，执行 `xcode-select --install`。

```sh
git clone https://github.com/itskylon/usque.git
cd usque
CGO_ENABLED=0 go build -ldflags="-s -w" -o usque .
./usque --help
```

确认帮助中有 `login`、`start`、`status`、`logs`、`stop` 和 `restart`。如果已经克隆，请在已有项目目录中编译。上游发布的二进制文件可能没有这些命令。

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

确认 `Type` 为 `team`，并核对返回的组织名。前台命令 `socks` 省略 `-c` 时读取当前目录的 `config.json`，可能是个人账号。后台命令 `start` 的默认配置见下文。

> [!IMPORTANT]
> 配置文件含设备私钥和访问令牌，请保留在本机并限制为本人可读写。不要上传配置、登录回调链接或完整账号输出。登录命令会注册新设备，不会覆盖已有文件。需要另外注册时可用 `./usque login acme -c config-acme-2.json`。

## 启动与停止

在项目目录执行 `./usque start -c config-acme.json` 即可后台启动，默认只监听本机 `127.0.0.1:11088`。关掉终端后服务继续运行。需要前台调试时，可改用 `./usque -c config-acme.json socks -b 127.0.0.1 -p 11088`。

**一次性设置**　如果希望从任意目录使用短命令，请先确认 `~/.local/bin` 在 `PATH` 中。在项目目录中创建两个符号链接，替换示例团队名。若目标已存在，请先核对原有配置。

```sh
mkdir -p "$HOME/.local/bin" "$HOME/.config/usque"
ln -s "$PWD/usque" "$HOME/.local/bin/usque"
ln -s "$PWD/config-acme.json" "$HOME/.config/usque/config.json"
```

| 命令 | 用途 |
| --- | --- |
| `usque start` | 后台启动，读取 `~/.config/usque/config.json`，不读取当前目录的配置 |
| `usque status` | 查看运行实例、监听地址、配置路径和企业 DNS 策略状态 |
| `usque logs` | 显示最近 50 行并实时跟踪，按 Ctrl+C 退出查看，代理继续运行 |
| `usque logs -n 10 --follow=false` | 只查看最后 10 行 |
| `usque logs --error` | 只看错误，可与 `--dns` 或 `--warp` 组合 |
| `usque logs --dns` / `usque logs --warp` | 只看 DNS 或隧道事件 |
| `usque logs --plain` | 保留时间戳，关闭着色、换行和重复合并，仍遮盖常见凭据 |
| `usque restart` | 按原参数重启，重新读取配置和企业 DNS 策略，已有连接会断开 |
| `usque stop` | 停止代理，之后可再次执行 `usque start` |

这组命令适用于 macOS 和 Linux，请用启动代理的同一系统用户运行。启动成功表示本机已监听，访问企业站点请按[验证连接](#验证连接)实测。后台日志按端口追加到用户缓存下的 `usque-control/socks-端口.log`，停止后仍可查看。

终端按时间和类别显示，连续相同消息会合并。管道自动使用纯文本，`NO_COLOR=1` 仅关闭颜色。先取当前日志最后 `-n` 行再过滤，按 Ctrl+C 退出。新版后台日志每份约 10 MiB，保留 3 份历史文件。分类和脱敏按文本匹配，分享日志前仍需检查敏感内容。

换端口可用 `usque start -p 11089`，用 `usque logs -p 11089` 查看对应日志。存在多个实例时，`status`、`stop` 和 `restart` 可用 `-p`、`-c` 或 `--pid` 筛选。停止和重启仅允许匹配一个实例。

### macOS 更新与回退

通过安装脚本安装到 `~/.local/bin/usque` 后可运行以下命令。

```sh
usque version          # 当前版本和构建信息
usque update --check   # 仅检查正式版
usque update           # 下载、校验、备份并更新
usque rollback         # 与上一次备份交换，无需联网
```

更新读取 `itskylon/usque` 最新的稳定 GitHub Release。普通 main 提交不会触发更新。下载包会核对 SHA-256、macOS 本地签名完整性和版本号。项目使用临时签名，未做 Apple 开发者公证。

更新和回退会短暂重启本安装启动的新版后台代理，沿用配置文件和端口，检查 SOCKS5 握手。原来启用了企业 DNS 或健康检查时，也会核对策略和站点连通性。启动或检查失败会尝试恢复旧程序和代理。手动启动的进程、其他安装和无法识别的旧实例保持不动。第一次从不支持更新的版本迁移时，重新运行安装脚本，再用 `usque restart -p 11088` 让旧后台加载新版。

维护者发布时，将稳定版本标签（如 `v4.2.2`）推到 `itskylon/usque`。GitHub Actions 会测试并构建通用安装包及校验文件，再随其他平台一起发布。可在 Mac 上运行 `bash scripts/package-macos.sh dev` 在 `dist-mac/` 生成本地测试包。

### 自动健康检查与重连

使用自动企业 DNS 的 `socks` 服务可单独启用健康检查。仅适用于监听本机回环 IP、未设置 SOCKS 用户名密码且开启证书校验的实例。默认关闭。

例如，使用 `config-acme.json` 时，在同一目录创建 `config-acme.health.json`，将示例域名换成 1 到 8 个允许定期探测的 HTTPS 主机名。

```json
{"hosts":["git.corp.example.com","ci.corp.example.com"]}
```

执行 `usque restart -p 11088` 加载配置。用 `usque status` 查看最近一次结果、连续失败轮数和重连次数，用 `usque logs` 查看状态变化。移除健康检查文件并重启即可关闭。配置无效时代理继续运行，日志会提示检查已禁用。

- 启动约 5 秒后首次检查，每轮结束 1 分钟后再查。各站点并行通过本机 SOCKS5 和企业 DNS 请求 `HEAD /`，超时 8 秒，不带登录凭据，不跟随跳转。
- 收到任何 HTTP 响应都算网络连通，包括登录跳转和 403。这项检查无法判断账号是否有访问权限。
- 所有站点连续 3 轮都无响应时重建当前 WARP 隧道，保留本机监听，已有连接可能中断。15 秒后复测，两次主动重连至少间隔 10 分钟。检查不会改走直连，也不会拉起已退出的进程。

### 企业会话提醒与重新认证

启用上述健康检查后，`usque status -p 11088` 会分别显示网络连通性（Health）和企业站点的认证提示（Zero Trust）。同一站点连续两次出现相同的 Cloudflare Access 登录或拒绝提示时，Usque 会写日志并在 macOS 上发送通知。普通 403 不会触发重新认证。对于带 Cloudflare 标识且没有 Jenkins 标识的 401 或 403，Usque 会额外通过同一代理请求一次 `GET /`，最多读取 32 KiB，不保存响应正文。

在 macOS 上运行 `usque reauth -p 11088` 可手动打开[官方重新认证页面](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/configure/client-sessions/#manually-reauthenticate)。如需自动打开，请在原来的 `config-acme.health.json` 中保留站点列表并加入 `auto_reauth`，再执行 `usque restart -p 11088`。

```json
{"hosts":["git.corp.example.com","ci.corp.example.com"],"auto_reauth":true}
```

自动打开默认关闭。仅当站点明确要求刷新本组织身份，或原本正常响应的站点变为本组织的 Access 登录跳转时，才会在连续两次检测后打开。每次异常最多自动打开一次，两次自动打开至少间隔 30 分钟。

浏览器使用已验证的组织域名。请确保浏览器通过 WARP 访问组织和身份提供商的登录页面，并按要求完成验证。Usque 保留原设备和代理连接，打开浏览器后约每 15 秒复测，最长 5 分钟，恢复后回到常规检查频率。探测不读取浏览器登录态，无法确认个人权限、准确过期时间或仅在官方客户端显示的过期提示。

## 代理设置

### 按域名分流

在同一台 Mac 上运行 Usque 和 **Surge / Clash**，选择其中一个分流客户端并开启规则模式。让应用使用该客户端的系统代理或监听端口。应用若直接连接 `11088`，就会跳过客户端的分流规则。

以下是**增量配置**。把 `corp.example.com` 换成企业域名，把对应条目合并到现有配置中。企业规则应排在可能先匹配的通用规则以及 `FINAL` 或 `MATCH` 之前。已有企业域名规则集时，可直接把它指向「企业代理」，无需逐条重复添加域名。

「企业代理」是示例组名，可以统一替换。以下以 HTTPS（TCP）访问为例。这个组只包含 `WARP-SOCKS5`，Usque 停止时，组内没有直连或订阅节点可供回退。

### Surge

```ini
[Proxy]
WARP-SOCKS5 = socks5, 127.0.0.1, 11088

[Proxy Group]
企业代理 = select, WARP-SOCKS5

[Rule]
DOMAIN-SUFFIX,corp.example.com,企业代理
```

如果还想在普通代理组里手选 WARP，把 `企业代理` 加到已有的 `select` 候选列表中。例如已有 `Auto` 组时，可以写成 `Proxy = select, Auto, 企业代理`。保留原有节点和选项。详见 [Surge 策略组说明](https://manual.nssurge.com/policy-groups/overview.html)。

### Clash

以下以使用 Mihomo 内核的 Clash 客户端为例。将条目分别并入对应的 YAML 列表，避免重复定义顶层键。

```yaml
proxies:
  - name: WARP-SOCKS5
    type: socks5
    server: 127.0.0.1
    port: 11088

proxy-groups:
  - name: 企业代理
    type: select
    proxies: [WARP-SOCKS5]

rules:
  - DOMAIN-SUFFIX,corp.example.com,企业代理
```

要在普通代理组里手选 WARP，把 `企业代理` 加到 `Proxy` 组自己的 `proxies` 列表中。例如已有 `Auto` 组时，可以写成 `proxies: [Auto, 企业代理]`。详见 [Mihomo 代理组配置](https://wiki.metacubex.one/config/proxy-groups/)和[路由规则](https://wiki.metacubex.one/config/rules/)。

如果只想让企业域名走 WARP，两种客户端都可以跳过手选步骤，保留普通代理组原来的选择。

### 应用单独接入

在需要访问企业站点的应用里打开代理设置，填入以下参数。

| 设置项 | 值 |
| --- | --- |
| 代理类型 | SOCKS5 |
| 服务器 | `127.0.0.1` |
| 端口 | `11088`，与启动时的 `-p` 一致 |
| 通过代理解析域名（远程 DNS） | 开启，让 Usque 收到原始域名 |

如果应用接受代理 URL 且支持 `socks5h`，可直接填入 `socks5h://127.0.0.1:11088`。末尾的 `h` 表示由代理解析主机名。

### 企业 DNS 如何生效

用浏览器登录生成的企业配置启动 `socks`、`http-proxy`、`l4-socks` 或 `l4-http-proxy` 时，Usque 会校验设备和组织，读取当前策略中的 Gateway 名称及可用地址。每 15 分钟自动刷新，隧道重连成功后也会刷新。新策略通过校验后用于后续解析，已有业务连接保持不变。

隧道重连后，Usque 会换掉旧的 DoH 连接池，通过企业 Gateway 查询 `cloudflare.com` 验证解析，只查 DNS，不访问该网站。用 `usque logs --dns` 查看结果，`Gateway query succeeded` 表示探测成功。

- 重连探测遇到传输故障，或日常查询连续 3 次超时、HTTPS 连接失败时，Usque 会重建 DoH 连接池并复测。故障触发的重建至少间隔 15 秒。
- 复测仍遇到传输故障才会请求重连 WARP，可能短暂中断已有连接。与站点健康检查共用 10 分钟的主动重连间隔。域名不存在、HTTP 403 和调用方取消请求不会触发 DNS 恢复。
- 本机 SOCKS5 客户端提前关闭导致的 `broken pipe` 在格式化日志中按普通信息合并，`usque logs --error` 会过滤这类记录。上游连接错误仍会显示。

终端中的 `usque status` 会按窗口宽度分组显示。设置 `NO_COLOR=1` 可关闭颜色。使用 `usque status --plain`、管道或重定向可保留原始文本格式。

运行 `usque status -p 11088` 查看 `Gateway DNS`。这里显示企业 DoH 地址、最近成功获取时间（`fetched`）和策略下发的 IP（如有）。

- `active` 表示企业 DNS 策略已加载。单次查询或网站登录是否成功，仍需单独验证。
- `stale` 表示最近刷新失败，显示失败时间并继续使用本次运行中上一次验证通过的策略。刷新成功后恢复为 `active`。
- `disabled (explicit DNS override)` 表示启动参数手动指定了其他解析方式。

自动模式下，DNS over HTTPS（DoH）经 WARP 发送，不改 macOS 系统 DNS。策略仅保留在内存中。启动时获取失败或策略无效会阻止启动。目标域名查询失败时不会改用公共 DNS 重试。

- 企业 DNS 需要客户端把**域名**交给 SOCKS5 代理。如果客户端只传 IP，Usque 仍通过 WARP 连接该 IP，但不会再向企业 DNS 查询域名。
- 显式指定 `-d` 或启用 `-l` 会覆盖自动策略。企业配置通常保持默认即可。

## 验证连接

**先单独验证 Usque。** 确认端口正在监听后，把 `HOST` 换成你有权访问的企业站点域名，在同一个终端执行以下命令。

```sh
HOST=git.corp.example.com
curl -q --noproxy '' --proxy socks5h://127.0.0.1:11088 \
  --connect-timeout 6 --max-time 20 -sS -o /dev/null \
  -w 'HTTP %{http_code}  total %{time_total}s\n' "https://$HOST/"
```

HTTP 200 或跳转到预期登录页的 302 说明站点已响应。这条命令直接连接 Usque，无法验证分流规则。

**再验证 Surge / Clash。** 让浏览器使用分流客户端，重新打开企业站点，在客户端的请求或连接记录中查找该域名。确认命中企业规则，策略为 `企业代理 → WARP-SOCKS5`。再打开一个普通网站，确认它沿用原有策略。最后登录企业站点，打开实际项目核实权限。

使用 Surge for Mac 时，也可以在刚才的终端检查策略组和规则命中情况。

```sh
SC=/Applications/Surge.app/Contents/Applications/surge-cli
"$SC" policy-group get "企业代理"
"$SC" rule explain "$HOST"
"$SC" http probe "https://$HOST/"
```

## 常见问题

| 现象 | 先检查什么 |
| --- | --- |
| `Type: free` 或找不到 `config.json` | 核对当前目录和 `-c` 路径。企业浏览器登录使用 `login 团队名`，普通 `register` 默认注册个人账号。 |
| `no running Usque instance matches` | 用 `lsof` 检查端口。无监听就用 `socks` 启动。若有监听，核对进程、系统用户、端口和版本。旧实例需先用新版启动一次。若日志有 `Local stop/restart unavailable`，检查用户缓存目录权限。 |
| `address already in use` | 检查占用者。已运行的目标实例可直接复用。若改端口，同步更新应用中的代理端口。 |
| `Proxy` 菜单里找不到「企业代理」 | 在现有的手动选择组中显式加入「企业代理」，再确认客户端加载了修改后的配置。 |
| curl 测试成功，Surge / Clash 访问失败 | 确认浏览器使用分流客户端，检查是否有其他规则先匹配了企业域名。核对最终节点是否指向 `127.0.0.1:11088`，以及客户端是否把域名交给 Usque。 |
| 应用单独接入时打不开站点 | 核对应用的 SOCKS5 地址和端口，确认已开启远程 DNS，且目标站点不在代理例外列表中。 |
| HTTP 403 或登录反复跳转 | 检查企业账号、Gateway DNS 启动日志、客户端是否传递域名，以及浏览器登录状态。若仍失败，请组织管理员核对设备策略和站点访问权限。 |

更多用法见[英文命令参考](README.md#usage)。实现可参阅[浏览器登录](cmd/login.go)、[策略获取](api/registration.go)、[域名解析](internal/gateway.go)和[进程控制](cmd/control_unix.go)。
