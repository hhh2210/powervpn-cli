# 工作原理和安全边界

## 各部分做什么

```text
powervpn run lab-a -- cmd                       你的用户身份
  ├─ Portal 登录、选资源（和官方客户端走同一套认证，不绕过登录）
  ├─ 通过 VICI 让 charon 建 IKEv1 和隧道
  └─ 作为 ssh 的 ProxyCommand 转发 ──► 只有目标 IP 走隧道

powervpn-native-helper                          root LaunchDaemon，安装一次
  ├─ 常驻运行打过补丁的 charon（strongSwan 6.0.7）
  ├─ VICI 代理：逐帧检查命令与配置字段
  ├─ 控制接口：查状态、加删目标路由、读脱敏日志、重启 charon
  └─ 把 charon 的日志脱敏后写进只有 root 能读的轮转日志
```

charon 是 strongSwan 里负责 IKE 的进程，VICI 是它的控制协议。

## 权限边界

- 默认路由、DNS 和代理都不动，只有你配置的目标 IP 走隧道。
- helper 只给安装时登记的目标 IP 加 `/32` 路由。这份白名单归 root 所有，所以改了目标 IP 要重新执行 `native install`。
- helper 不执行调用方给的任何命令或路径，控制 socket 只对安装它的用户开放，charon 的原始 socket 只有 root 能访问。
- 只有在没有任何会话时，helper 才会重启 charon，而且有次数上限。
- 常驻的 root 进程只运行复制进 `/Library/PrivilegedHelperTools/com.hhh2210.powervpn-native/`、校验过的副本，
  从不执行 Homebrew 目录（当前用户可写）里的文件。
- 安装这一步本身和任何 `sudo` 命令一样，信任你自己账户下的文件。

## 会话怎么结束

正常断开时会核对路由、SA、连接配置、共享密钥和 Portal 登出。

- Portal 登出前后各做一次只读探测，只有确认会话已失效才报告清理完整。网关对登出请求返回的 HTTP 302 不会被跟随，也不直接算成功。
- 异常退出后的恢复只能证明本机的部分已清理。Portal 登出无法确认时保留原记录，下次连接前归档到
  `~/.local/state/powervpn/native-recovery-*.json`。
- 清理方式由会话记录里的 backend 决定，改 `targets.json` 不会清掉另一个后端没做完的清理。没有 backend 字段的旧记录按 vendor 处理。

持有隧道的代理进程每 5 秒查一次自己的 IKE SA，连续 3 次确认不存在才结束会话并照常清理。查询失败或超时不算数，
不会因此断开正在跑命令的会话。

## 长会话怎么续期

IKE 连接的寿命是 8 小时，网关会在到期前约 1 秒删掉它。从 0.3.0 起，charon 提前 2 分钟重新握手，旧连接再保留 2 分钟，
隧道和路由都不变。实测见 [evidence/native-ike-rekey.md](evidence/native-ike-rekey.md)。

## 为什么要给 strongSwan 打补丁

LeadSec 网关用的是带私有扩展的 IKEv1：

- Quick Mode 里要带一段 `ADDRULE` 载荷，描述要访问的资源。
- Main Mode 的第一个包要带 `NEW CLIENT` 这个 Vendor ID。缺了它，网关照样完成 IKE、建隧道、转发入向流量，
  就是不给虚拟 IP 回 ESP，表现为能连上却收不到任何回包。补上之后对照实验 6/6 对 0/6，随后连续 10/10 都能 SSH 上去。

另外几个补丁修的是 strongSwan 在 macOS 上的问题。补丁和清单在 [`patches/strongswan-6.0.7/`](../patches/strongswan-6.0.7)，
过程和数据见 [evidence/native-strongswan-backend.md](evidence/native-strongswan-backend.md)。

## 旧方案

`targets.json` 里不写 `backend` 或写 `"vendor"` 时，powervpn 改为驱动官方客户端装的特权 helper。
它只作为回退保留，见 [vendor-backend.md](vendor-backend.md)。
