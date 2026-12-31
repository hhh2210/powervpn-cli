# native：IKE SA 满 8 小时后会话中断

状态（2026-12-31）：已修复。短寿命实测通过；一次真实会话连续跨过了两次 8 小时的更换，
更换时正在运行的 ssh 都没有断。结果在文末。

## 现象

Portal 下发的 IKE 寿命是 28800 秒（`list-sas` 的 `established + rekey-time`）。2026-12-30 的 helper 日志里，
两次会话都在约 8 小时后结束，之后要等下一次 `powervpn run` 重新登录：

| route add（本地时间） | route delete（`sa_gone`） | 时长 |
|---|---|---|
| 12-29 23:39:16 | 12-30 07:39:23 | 8 h 0 min 7 s |
| 12-30 07:47:05 | 12-30 15:47:13 | 8 h 0 min 8 s |

`sa_gone` 由 helper 每 5 秒核对一次、连续两次查不到 IKE SA 才记录，所以多出的几秒是核对间隔。

## 原因

**网关在寿命到期前约 1 秒主动删除 IKE SA，而 CLI 到那时还没有开始更换。**

旧参数是 `rekey_time = 寿命`、`over_time = 0`：strongSwan 在满 28800 秒的那一秒才开始更换，也在同一秒删除旧的。
旧 charon 日志（只摘事件，2026-12-30 安装测试版之前保存）里，两次断线的顺序相同：

```
received DELETE for ESP CHILD_SA
received DELETE for IKE_SA powervpn-thu21-4f350923[1]
deleting IKE_SA powervpn-thu21-4f350923[1]
initiating Main Mode IKE_SA powervpn-thu21-5772bc4a[2]     ← 下一次 run 新建的会话
```

中间没有 `reauthenticating IKE_SA`，也没有第二次 Main Mode。网关按协商的寿命计时，不是固定的 8 小时：
实测会话的寿命是 300 秒，网关在第 299 秒发来 DELETE。

所以更换必须早于寿命开始，只调 `over_time` 没有用。

### 只留出交接时间还不够（源码可证，未复现）

IKEv1 没有 IKE rekey，更换就是重新做一次 Main Mode，child SA 移到新 IKE SA 上
（`task_manager_v1.c` 的 `queue_ike_reauth`）。上游代码还会为新 IKE SA 把虚拟 IP 再安装一次，
而 kernel-pfroute 每次安装都新建一个 utun：

- kernel-libipsec 按地址登记设备，后建的覆盖先建的；
- 旧 IKE SA 销毁时，删掉的是先建的那个，helper 的 `/32` 路由正指着它，后建的也从登记里移除；
- 如果第二次安装失败，唯一的 utun 随旧 IKE SA 一起消失。

无论哪种，IKE SA 仍是 ESTABLISHED，隧道却不通，watchdog 看不出来。

## 改动

- `reauth_time = 寿命 − 120`、`over_time = 120`、`rekey_time = 0`。Main Mode 提议的寿命是两者之和，仍为 28800。
  用 `reauth_time` 是因为只有这条路径会在 child 正在 rekey 时推迟。
- strongSwan 补丁 0006：重新握手时把已安装的虚拟 IP 连同 child SA 一起交给新 IKE SA，不再安装第二次，
  utun、名字和路由都不变（IKEv2 rekey 本来就是这样做的）。
- helper 在 `status` 里声明 `ike-reauth`。CLI 只对声明了它的 helper 发新参数，旧 helper 继续用旧参数。
  broker 只接受这两种形状；`install.sh` 拒绝安装不含 0006 的 runtime。

## 重新握手失败时

child SA 在 Main Mode 完成之前就已经移走，所以失败时旧 IKE SA 不能兜底。网关不回应时，Main Mode 重传约 36 秒后放弃，
会话比原来早约 84 秒中断；明确拒绝时最多早 120 秒。下一次 `run` 照旧重新登录。

改成“新 IKE SA 建好以后再移交 child”可以保留原来的剩余寿命，但要改 IKEv1 状态机，目前不做。

## 考虑过的其他做法

| 做法 | 不选的原因 |
|---|---|
| 只靠下一次 `run` 重连 | 就是现状，跨过 8 小时的命令会断 |
| 空闲时提前重连 | 长命令仍会断；网关不接受重新握手时的退路 |
| 提议更长的寿命 | 网关可以按自己的 28800 秒执行，而且只是推迟 |
| 在 kernel-pfroute 里对虚拟 IP 计数 | 也能保住 utun，但补丁更大，接口查询失败时仍会丢 |
| utun 变了以后由 helper 重加路由 | libipsec 的登记已经没了，加了路由也不通 |

## 实测方法

`powervpn-native-trial --ike-rekey-probe thu21` 通过已安装的 helper 建一个 IKE 寿命 300 秒的会话，运行约 9 分钟，
期间持有与 `run` 相同的锁。一条 ssh 全程每秒输出一行。预期过程：

| 秒 | 事件 |
|---|---|
| 180 | IKE SA A 换成 B，child 随之移交 |
| 300 | A 删除 |
| 330 | 只有 B 存在时 child rekey（生产环境里是交接约 17 分钟后） |
| 360 / 480 | B 换成 C / B 删除 |

判定规则在 `NativeRekeyEvidence.swift`，有离线测试。网关如果拒绝 300 秒这个寿命，结果只算“无法判断”。

短寿命测试不能证明隧道在真实的 8 小时之后仍然能用，所以另外观察了一次超过 8 小时 20 分钟的正式会话
（28680 秒重新握手、28800 秒删除旧 SA、约 29700 秒 child rekey、约 30000 秒旧 child 到期）。

## 2026-12-30 实测（thu21，IKE 寿命 300 秒）

全部 12 项检查通过：

| 秒 | 观察到的状态 |
|---|---|
| 180 | IKE 1 → 2，同一秒内建立，child 1 随之移交 |
| 299 | 网关发来 IKE 1 的 DELETE；会话不受影响 |
| 330 | 只有 IKE 2 时 child 1 → 2 |
| 360 / 480 | IKE 2 → 3 / IKE 2 消失 |

- 同一条 ssh 连接全程没断，515 行输出，最大间隔 1.4 秒（正常约 1 秒）。
- 目标路由始终在 utun5；清理后 utun 消失，Portal 登出前会话仍有效，登出核对通过。
- 之后用 0.3.0 的 CLI 建立正式会话，charon 记录为 28680 秒重新握手、寿命 28800 秒；已安装的 0.2.2 CLI 能复用这个会话。

## 2026-12-30 至 12-31 实测（thu21，真实的 28800 秒寿命）

用 0.3.0 的 CLI 建立会话（12-30 21:00:09），一条 `powervpn run` 的 ssh 每 5 秒输出一行，
另有只读的 `list-sas` 采样记录 SA 变化：

| 本地时间 | 会话年龄（秒） | 观察到的状态 |
|---|---|---|
| 21:55 至 04:20 | 3301 至 26403 | child 正常 rekey 8 次，IKE SA 不变 |
| 04:58:10 | 28681 | 新 IKE SA 已建立，现有 child 随之移交 |
| 05:00:10 | 28801 | 旧 IKE SA 消失；旧版本会在这里断线 |
| 05:15:12 | 29703 | 只有新 IKE SA 时 child rekey 成功 |
| 05:20:13 | 30004 | 旧 child 到期，只剩新 child |

- 同一条 ssh 从 21:00:28 到 05:30:04 没有断，6113 行输出，最大间隔 6 秒（正常 5 秒，时间戳精度 1 秒）。
  05:30 由测试脚本主动结束。
- 05:30:49 新的 `run` 直接复用这个会话，用时 0.19 秒。

### 同一会话的第二次更换（12-31）

会话没有重建，12:50:10 起用另一条 ssh 每 5 秒输出一行，观察到 13:36:01：

| 本地时间 | 当前 IKE SA 的年龄（秒） | 观察到的状态 |
|---|---|---|
| 12:56:10 | 28680 | 开始重新握手，同一秒内新 IKE SA 建立，child 随之移交 |
| 12:58:10 | 120（新 SA） | 旧 IKE SA 消失 |
| 13:30:14 | 2044（新 SA） | 只有新 IKE SA 时 child rekey 成功 |
| 13:35:14 | 2344（新 SA） | 旧 child 到期，只剩新 child |

这条 ssh 没有断，551 行输出，最大间隔 6 秒，最后由测试脚本主动结束。

真实寿命下共有这两次更换的样本，来自同一个会话。没有覆盖：重新握手时网关不回应或拒绝、
更换期间 Mac 睡眠或切换网络、会话超过 8 小时以后的 Portal 登出。
