# powervpn：清华 PowerVPN 的 Mac 命令行客户端

**在 Mac 上用一条命令连清华 PowerVPN，SSH 到校内服务器。** 原生支持 Apple Silicon（M 系列芯片），不需要安装官方客户端，也不需要 Rosetta。

*Unofficial command-line client for Tsinghua University's PowerVPN on macOS. Native on Apple Silicon, no official app needed: SSH to servers behind the VPN from a terminal, a script or a coding agent. Built on strongSwan (IKEv1/IPsec).*

```console
$ powervpn run lab-a -- hostname
login01
```

- **一条命令就够。** `powervpn run` 会自动登录、建立隧道、执行命令；已经连着时直接复用，通常不到半秒。
- **不影响你上网。** 只有你配置的服务器 IP 走隧道，默认路由、DNS 和 Surge 这类代理都不改。
- **常用工具照常用。** 连上之后，`ssh`、`rsync`、VS Code / Cursor Remote-SSH 都走同一条连接。
- **长时间不断线。** 从 0.3.0 起会自动续期，不会满 8 小时就断开。
- **适合脚本和 coding agent。** 退出码原样返回，出错时最后一行写明下一步该做什么。

> 这是非官方项目，和清华大学、PowerVPN 的厂商都没有关系。它用你自己的账号，走和官方客户端相同的登录流程，不绕过任何认证。

## 第一次使用

开始之前准备好：

- Apple Silicon Mac，macOS 14 或更新，已装 [Homebrew](https://brew.sh)
- 你的 VPN 门户（Portal）账号和密码
- 服务器的 IP、SSH 用户名和密码，以及它在 Portal 资源列表里的名字

下面用 `lab-a` 代表你的服务器，名字可以自己取，但每一步要一致。

### 1. 安装

```sh
brew install hhh2210/powervpn/powervpn
```

macOS 15 及以上直接下载编译好的版本；macOS 14 会在本机编译，约几分钟。

### 2. 写账号密码

```sh
mkdir -p ~/.config/powervpn
cat > ~/.config/powervpn/credentials.env <<'END'
PORTAL_USERNAME=你的账号
PORTAL_PASSWORD=你的密码
END
chmod 600 ~/.config/powervpn/credentials.env
```

密码只从这个文件读，不会出现在命令行参数或日志里。权限不是 `600` 时会拒绝运行。

### 3. 写要连的服务器

```sh
cat > ~/.config/powervpn/targets.json <<'END'
{
  "portalOrigin": "https://<Portal 地址>:<端口>",
  "backend": "native",
  "targets": {
    "lab-a": {
      "host": "<服务器 IPv4>",
      "user": "<SSH 用户名>",
      "resource": "<Portal 里的资源名>"
    }
  }
}
END
chmod 600 ~/.config/powervpn/targets.json
```

- `portalOrigin`：在浏览器里登录 VPN 门户时用的地址。
- `resource`：要和 Portal 资源列表里的名字一字不差。
- `backend`：必须写 `"native"`，不写会用[旧方案](docs/vendor-backend.md)。
- 可以写多台服务器，但同一时间只能连一台，换之前先 `powervpn down`。

### 4. 安装后台服务

```sh
sudo "$(brew --prefix)/bin/powervpn" native install
```

看到 `install: native backend running` 就好了。以后新增或修改服务器 IP，要重新执行一次。

### 5. 配 SSH

在 `~/.ssh/config` 里加一段，`HostName` 和 `User` 要和第 3 步一致：

```text
Host lab-a
  HostName <服务器 IPv4>
  User <SSH 用户名>
  ControlMaster auto
  ControlPath ~/.ssh/cm-%C
  ControlPersist 8h
```

不要写 `ProxyCommand`，`powervpn` 会自己加上。

### 6. 把 SSH 公钥装到服务器上

之后的连接都在后台建立，没法输入密码，所以要先装好公钥。还没有密钥就先运行 `ssh-keygen -t ed25519`，然后：

```sh
powervpn ssh lab-a -- 'umask 077; mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys' < ~/.ssh/id_ed25519.pub
```

它会先让你确认服务器的指纹（输入 `yes`），再问一次服务器的 SSH 密码。这一步不能用 `ssh-copy-id`，因为这时还没有隧道。

密钥设了 passphrase，或者不在默认路径，见[排查 SSH 登录](docs/troubleshooting.md#ssh-登录被拒绝)。

### 7. 检查并连一次

```sh
powervpn doctor                  # 应显示 ready
powervpn run lab-a -- hostname   # 应打印服务器的主机名
```

第二条能打印出主机名，就全部配好了。

## 日常使用

| 想做什么 | 命令 |
|---|---|
| 在服务器上跑一条命令 | `powervpn run lab-a -- 'nvidia-smi'` |
| 先连上，再用 `ssh`、`rsync` 或 Remote-SSH | `powervpn up lab-a`，然后照常 `ssh lab-a` |
| 看有没有连着 | `powervpn status` |
| 断开 | `powervpn down` |
| 检查哪里有问题 | `powervpn doctor` |

多个 `run` 可以同时跑，共用一条连接。用完不用急着 `down`，它会断开所有正在用这条连接的命令。

## 交给 Agent

配好之后，把这段放进 `CLAUDE.md`、`AGENTS.md` 或 agent 的 skill 里，把 `lab-a` 换成你的服务器名：

```text
在服务器上执行命令：powervpn run lab-a -- '<命令>'
它会自己连接和重试，不要另外调用 up 或 down，也不要运行 sudo。
先看 stderr 最后两行是不是 "powervpn run: ..." 和 "next: ..."：
- 不是：退出码来自远端命令本身，包括 75 和 77，按命令的结果处理，不要自动重跑。
- 是，退出码 75：等约 10 秒原样重跑；连续 3 次还不行就告诉我。
  如果原因是 session_lost，命令可能已经执行了一部分，重跑有副作用的命令前先检查。
- 是，退出码 77：停下来，把这两行发给我。
```

PowerVPN 自己出错时，stderr 最后两行固定是 `powervpn run: <原因>` 和 `next: <下一步>`，退出码是：

| 退出码 | 意思 | 怎么办 |
|---|---|---|
| 75 | 暂时不行：会话忙、启动失败或中途断开 | 等一会儿原样重跑 |
| 77 | 需要人处理：后台服务没装，或账号、公钥、配置被拒 | 照 `next:` 那一行做 |

没有这两行，就是远端命令自己的退出码，即使它也是 75 或 77。

## 出问题时

先跑这两条：

```sh
powervpn doctor        # 指出第一个要修的问题和下一步
powervpn native log    # 最近的连接记录，已脱敏，不需要 sudo
```

最常见的几种：

| 看到什么 | 原因和处理 |
|---|---|
| `ssh_auth_rejected` | 服务器不接受你的 SSH 密钥。公钥没装，按第 6 步装；有 passphrase，要加进 ssh-agent；ssh-agent 里密钥太多，要设 `IdentitiesOnly`。[具体做法](docs/troubleshooting.md#ssh-登录被拒绝) |
| `ssh_host_key_rejected` | 还没确认过服务器指纹，或者指纹变了。[具体做法](docs/troubleshooting.md#服务器指纹不被信任) |
| `native_helper_unavailable` | 后台服务没装或没在运行，重新执行第 4 步 |
| `connected_to_other_target` | 正连着另一台服务器，先 `powervpn down` |

其他情况见[排查指南](docs/troubleshooting.md)。还解决不了，欢迎[提 issue](https://github.com/hhh2210/powervpn-cli/issues)，附上 `powervpn doctor` 和 `powervpn native log 80` 的输出，发之前请检查一遍有没有不想公开的内容。

## 升级和卸载

```sh
brew upgrade hhh2210/powervpn/powervpn
powervpn native status
```

`native status` 显示 up to date 就完成了；否则照它的 `next:` 再执行一次第 4 步的命令。更新后台服务会断开当前连接，下次 `run` 会自动重连。

从 0.3.1 起，这两步可以合成一条 `powervpn upgrade`：需要时才要 sudo 密码，断开连接之前会先问你。

升级命令请写完整名字：只写 `powervpn` 时，Homebrew 可能要过一天才看到新版本。

卸载：

```sh
sudo "$(brew --prefix)/bin/powervpn" native uninstall
brew uninstall powervpn
```

## 常见问题

**M 系列芯片的 Mac 能用吗？** 能，而且只支持 Apple Silicon。整个客户端和 strongSwan 都是原生 arm64，不需要 Rosetta。Intel Mac、Windows 和 Linux 不支持。

**需要先装官方 PowerVPN 客户端吗？** 不需要，有 VPN 账号就行。

**会影响 Surge 这类代理或者平时上网吗？** 不会。它不改默认路由、DNS 和系统代理，只给你配置的服务器 IP 加路由。

**能用来连清华 WebVPN 或 SSLVPN 吗？** 不能，它只支持 PowerVPN 门户。

## 工作原理

powervpn 用你的账号登录 Portal、取得资源配置，再让一个常驻的 root 后台服务用打过补丁的 [strongSwan](https://www.strongswan.org) 建立 IKEv1/IPsec 隧道，最后作为 SSH 的 `ProxyCommand` 转发流量。

后台服务只给安装时登记过的服务器 IP 加路由，不执行调用方给的任何命令或路径，也只对安装它的用户开放。

- [工作原理和安全边界](docs/how-it-works.md)：各部分做什么、为什么要给 strongSwan 打补丁
- [从源码构建和参与开发](docs/development.md)

## 许可

powervpn-cli 使用 [MIT](LICENSE) 许可。后台服务运行的 strongSwan 是 GPL-2.0-or-later，附带的 OpenSSL libcrypto 是 Apache-2.0，两者的许可证和源码出处会随后台服务一起安装。
