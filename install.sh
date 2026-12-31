#!/bin/bash
set -euo pipefail

if [[ $(uname -s) != Darwin ]]; then
    echo '此安装包仅支持 macOS。' >&2
    exit 1
fi
if ! xcrun --find swiftc >/dev/null 2>&1; then
    echo '请先执行 xcode-select --install，安装完成后重试。' >&2
    exit 1
fi

root=$(cd "$(dirname "$0")" && pwd)
archive="$root/packages/usque-macos-universal.zip"
sha256=c76e1a32f3f66365429bc720600fa6b089198c305cd5b6ad2245e5cdb90a227f
if [[ $(shasum -a 256 < "$archive") != "$sha256  -" ]]; then
    echo '安装包校验失败，请重新下载。' >&2
    exit 1
fi

bin="$HOME/.local/bin"
mkdir -p "$bin"
mkdir -p -m 700 "$HOME/.config/usque"
tmp=$(mktemp -d "$bin/.usque.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
unzip -q "$archive" usque -d "$tmp"
chmod 755 "$tmp/usque"
codesign --verify --all-architectures "$tmp/usque"
"$tmp/usque" login --help >/dev/null
if [[ -d "$bin/usque" || -L "$bin/usque" ]]; then
    echo "请先检查已有的目录或符号链接 $bin/usque，安装已停止。" >&2
    exit 1
fi
if [[ -x "$bin/usque" ]] && "$bin/usque" update --help >/dev/null 2>&1; then
    # Never overwrite an installed release with the older bootstrap build.
    "$bin/usque" update
else
    if [[ -f "$bin/usque" ]]; then
        backup=$(mktemp "$bin/.usque-legacy.XXXXXXXX")
        cp -p "$bin/usque" "$backup"
        echo "已备份旧版到 ${backup}。旧版代理可在安装后用 usque restart 单独重启。"
    fi
    mv -f "$tmp/usque" "$bin/usque"
    if ! "$bin/usque" update; then
        echo '自动获取正式版失败，稍后可运行 usque update 重试。' >&2
    fi
fi

rc="${ZDOTDIR:-$HOME}/.zshrc"
line='export PATH="$HOME/.local/bin:$PATH"'
if ! grep -Fqx "$line" "$rc" 2>/dev/null; then
    printf '\n%s\n' "$line" >> "$rc"
fi
echo "Usque 已安装到 $bin/usque"
