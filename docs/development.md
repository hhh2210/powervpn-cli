# 从源码构建和参与开发

## 不用 Homebrew 安装

```sh
brew install autoconf automake libtool gettext bison gperf pkgconf openssl@3
git clone https://github.com/hhh2210/powervpn-cli.git
cd powervpn-cli
scripts/native/build_runtime.sh            # 拉 strongSwan 6.0.7，打补丁，编译，约 1–2 分钟
swift build -c release --arch arm64
mkdir -p ~/.local/bin && cp .build/release/powervpn ~/.local/bin/   # 或任何在 PATH 里的目录
sudo scripts/native/install.sh             # 代替 powervpn native install；升级后同样重跑
```

只需要 Xcode Command Line Tools，不需要完整的 Xcode。卸载用 `sudo scripts/native/uninstall.sh`。

## 测试

```sh
swift build --arch arm64
scripts/hermetic_swift_test.sh --no-parallel   # swift test，但读不到本机真实的 PowerVPN 状态
```

CI 的内容和每项检查的原因见 [ci.md](ci.md)。

## 目录

```text
Sources/
  PowerVPNBackend/       root helper 里的代码：VICI、helper 协议、日志、安装校验
  PowerVPNCore/          CLI 侧的公共代码：路由与清理判定、官方客户端协议、版本号
  PowerVPNPortal/        Portal 登录、凭据、cookie、资源目录
  PowerVPNProduct/       run/up/ssh/down 的编排；NativeTunnel 是 native 后端
  PowerVPNCLI/           命令行入口
  PowerVPNNativeHelper/  root helper（charon 守护、/32 路由）
  PowerVPNNativeTrial/   native 后端的实验驱动
patches/strongswan-6.0.7/  charon 补丁序列
scripts/native/            runtime 构建、安装、卸载
skills/powervpn/           作者自用的 agent skill
docs/                      协议取证、设计和历史记录
```

## 哪些改动会让用户重装后台

`powervpn native status` 比较 `install.sh`、helper 和 `runtime.tar` 的哈希。任何一个变了，用户升级后就要再跑一次
sudo，当前会话也会断开。所以这三个文件只随自己的源码变化，与 CLI 版本号、构建目录和构建时间无关：

- helper 只链接 `PowerVPNBackend`。只有 CLI 用的代码不要放进去，版本号尤其不行；
  `scripts/verify/helper_reproducible.sh` 用两个版本号在两个目录里各构建一次并比较，CI 也会跑。
- `scripts/native/pack_runtime.sh` 打包时固定文件时间、所有者和顺序；`build_runtime.sh` 发现产物里有构建目录就报错。

这只在工具链相同时成立：打包机的 Xcode 或 Homebrew 的 `openssl@3` 更新后，产物会变，用户仍要重装一次。

## 分支与发布

`main` 是唯一的长期分支，功能分支通过 PR 合进来，发布用 tag，见 [branching.md](branching.md)。
