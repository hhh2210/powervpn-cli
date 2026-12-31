# 排查指南

先跑 `powervpn doctor`，它会指出第一个要修的问题和下一步。命令失败时，stderr 最后的 `next:` 行也写明了该做什么。

下面用 `lab-a` 代表你的服务器。「第 N 步」指 [README 的「第一次使用」](../README.md#第一次使用)。

## SSH 登录被拒绝

`run` 报 `ssh_auth_rejected`（退出码 77）：服务器不接受 ssh 递上去的任何一把密钥。后台的 SSH 没法输入密码或 passphrase，
原样重跑不会好。`powervpn doctor` 不检查 SSH 登录，它显示 ready 也不代表能登录。

- **公钥还没装到服务器上**：按第 6 步装。每台服务器装一次；几台服务器共用同一个家目录时，装一次就够。
- **密钥设了 passphrase**：先把它加进 ssh-agent：

  ```sh
  ssh-add --apple-use-keychain ~/.ssh/id_ed25519
  ```

- **密钥不在默认路径**：ssh 只会自动尝试 `id_rsa`、`id_ecdsa`、`id_ed25519` 这些默认文件名。其他路径要在 `~/.ssh/config`
  的 `Host lab-a` 里写 `IdentityFile <你的私钥路径>`，第 6 步的命令也换成对应的 `.pub` 文件。
- **ssh-agent 里密钥太多**（`Too many authentication failures`）：服务器在试到正确那把之前就断开了。在 `Host lab-a` 里写下面两行，
  只递这一把：

  ```text
  IdentityFile <你的私钥路径>
  IdentitiesOnly yes
  ```

## 服务器指纹不被信任

`run` 报 `ssh_host_key_rejected`（退出码 77）：`known_hosts` 里没有这台服务器的主机密钥，或者它变了。

- **还没记下**：运行 `powervpn ssh lab-a -- true`，核对指纹后输入 `yes`。
- **变了**：先确认服务器确实换过密钥，再按 `next:` 行写的文件和行号删掉旧记录，然后同上。
- `~/.ssh/config` 里写了 `StrictHostKeyChecking yes` 时 ssh 不会提示，要自己把核对过的密钥加进 `known_hosts`。
- `~/.ssh/config` 里写了 `LogLevel QUIET` 时看不到 ssh 的原因，排查期间先改成 `LogLevel ERROR`。

## 其他 SSH 启动失败

报 `session_start_failed`（退出码 75，第一行是 `SSH master did not start`），可以原样重跑。
反复出现时，用 `powervpn ssh lab-a -- true` 看 ssh 自己怎么说。

## Portal 暂时连不上

`native_portal_unavailable` 或 `native_resource_unavailable`：Portal 或资源列表暂不可用。`run` 会重试几次，仍不行就返回 75。
这不是密码错误，等一会儿再跑。

## Portal 会话没有登出

报 `native_cleanup_unproven`：本机已经清理干净，但 Portal 上的会话还有效，这时会阻止自动重连。

1. 在浏览器里登录 Portal，结束那个会话。
2. 确认结束后运行：

   ```sh
   powervpn recovery clear --json --acknowledge-portal-logout
   ```

这个确认只能由你本人做，不要写进自动重试。

## 后台服务没在运行

`native_helper_unavailable` 或 `native_charon_unavailable`：按 `next:` 行重新安装 native 后端，也就是第 4 步。

## 虚拟 IP 没装上

`native_local_vip_failed`（退出码 77）：charon 没能在本机把隧道的虚拟 IP 装到 utun 上。这是本机故障，不是网关拒绝。

空闲时后台服务会自动重启一次 charon 并重试（30 分钟内最多 3 次，两次之间至少 60 秒）。仍失败时运行下面这条，再重跑：

```sh
sudo launchctl kickstart -k system/com.hhh2210.powervpn-native
```

失败消息里会带上 charon 自己的报错，`powervpn recovery inspect --json` 的 `originalFailureDetail` 里也有。
原因分析见 [evidence/native-vip-stale-interface-cache.md](evidence/native-vip-stale-interface-cache.md)。

## 连接中途断开

后台服务重启会让隧道消失，而 ssh 进程可能还在。powervpn 会在约 15 秒内发现并结束这个会话，`powervpn status` 随之变为
`disconnected`。这期间执行 `run`，会先等旧会话收尾再自动重连。命令执行到一半才断时，报 `session_lost`（退出码 75）。

用 0.3.0 之前的版本建立的会话满 8 小时会断开。升级后要按 `powervpn native status` 的提示更新后台服务，新建的会话才会自动续期。

## 日志

```sh
powervpn native log [行数]    # 不需要 sudo
```

它列出最近的连接尝试（每个阶段的结果和耗时），以及后台服务和 charon 的日志。

| 文件 | 内容 |
|---|---|
| `~/.local/state/powervpn/native-attempts.log` | 连接尝试 |
| `/var/log/powervpn-native/native.log` | 后台服务和 charon，只有 root 能读，最多约 5 MB |
| `/var/log/powervpn-native-helper.log` | 只收写不进上面那份日志的行和致命错误，从不收 charon 的行 |

写入前都已脱敏：引号和方括号里的身份、长十六进制和类似 token 的字符串一律替换成 `<redacted>`，因为 Portal 的会话 id 就是本机的 IKE 身份。

## 旧方案（vendor 后端）

见 [vendor-backend.md](vendor-backend.md)。
