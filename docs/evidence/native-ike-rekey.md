# native：IKE SA 满 8 小时后会话中断

状态（2026-12-30）：代码与补丁已写，**网关是否接受提前重新握手尚未实测**。实测结果补在文末。

## 现象

Portal 下发的 IKE 寿命是 28800 秒（`list-sas` 的 `established + rekey-time`）。2026-12-30 的 helper 日志里，
两次会话都在约 8 小时后结束，之后要等下一次 `powervpn run` 重新登录：

| route add（本地时间） | route delete（`sa_gone`） | 时长 |
|---|---|---|
| 12-29 23:39:16 | 12-30 07:39:23 | 8 h 0 min 7 s |
| 12-30 07:47:05 | 12-30 15:47:13 | 8 h 0 min 8 s |

`sa_gone` 由 helper 每 5 秒核对一次、连续两次查不到 IKE SA 才记录，所以多出的几秒是核对间隔。

## 原因

旧参数是 `rekey_time = 寿命`、`over_time = 0`。strongSwan 在 `rekey_time` 更换 IKE SA，在
`rekey_time + over_time` 删除旧的（`ike_sa.c` 的 `set_state`），两个任务排在同一秒，由不同的工作线程抢同一个 SA。
删除先抢到时，CHILD 和 IKE SA 都被删掉，更换任务找不到 SA，直接结束，新的 Main Mode 根本没有开始。

这两次断线就是这种情况（或者网关先发来了 DELETE，现有记录分不开）：charon 的 IKE 编号在创建对象时递增，
握手失败也占号。同一个 charon 进程里有四次 `route add`，第四个会话的 IKE 编号正好是 4，
CHILD 编号 23 也正好等于四个会话按每 3300 秒换一次算出的 9 + 9 + 1 + 4。如果到期时建过新的 IKE SA，编号至少是 6。
所以这两次断线**不能**说明网关是否接受重新握手。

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

短寿命测试不能证明 Portal 会话在真实的 8 小时处仍然有效。还需要一次正式会话超过 8 小时 20 分钟
（28680 秒重新握手、28800 秒删除旧 SA、约 29700 秒 child rekey、约 30000 秒旧 child 到期）。
