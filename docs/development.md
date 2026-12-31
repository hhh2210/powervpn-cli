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
  PowerVPNCore/          VICI、helper 协议、路由与清理判定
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

## 分支与发布

`main` 是唯一的长期分支，功能分支通过 PR 合进来，发布用 tag，见 [branching.md](branching.md)。
