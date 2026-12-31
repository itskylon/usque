# Usque 安装与使用（macOS）

### 1. 准备终端

确认你的 GitHub 账号有本仓库的读取权限，并已配置 Git 的 HTTPS 登录。打开「终端」，首次使用 Git 时先执行 `xcode-select --install`，按提示完成安装。

### 2. 一键安装

```sh
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && git clone -q --depth 1 https://github.com/itskylon/usque.git "$d" && bash "$d/install.sh") && export PATH="$HOME/.local/bin:$PATH"
```

### 3. 登录企业账号

```sh
usque login knwork -c "$HOME/.config/usque/config.json"
```

同意条款后输入 `y` 并回车，在浏览器完成验证。等终端显示 `Config saved to` 再继续。

### 4. 启动并检查

```sh
usque start
usque status -p 11088
```

看到 `Running` 和 `127.0.0.1:11088` 即可。

### 5. 设置 Surge 或 Clash

在 [Surge](README.zh-CN.md#surge) 或 [Clash](README.zh-CN.md#clash) 添加 SOCKS5 节点 `127.0.0.1:11088`，将公司域名规则指向该节点。开启规则模式和系统代理。

### 6. 验证访问

用浏览器打开公司 Git，确认能登录并查看项目。重启电脑后执行 `usque start`。查看日志用 `usque logs`，更新用 `usque update`，回退用 `usque rollback`。
