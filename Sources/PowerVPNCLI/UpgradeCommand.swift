import Darwin
import Foundation
import PowerVPNCore

/// What `powervpn upgrade` needs from the machine.
struct UpgradeDependencies {
  /// The Homebrew keg this process runs from; nil for any other install.
  var payload: NativeBundledPayload? = .current
  var effectiveUserID: uid_t = geteuid()
  var backendInstalled: () -> Bool = {
    FileManager.default.fileExists(atPath: NativeHelperPaths.home + "/powervpn-native-helper")
  }
  /// Whether a tunnel is up, `powervpn ssh` included; nil when the helper does
  /// not answer.
  var sessionLive: () -> Bool? = {
    (try? NativeHelperClient.send(.init(op: .status)))?.routes.map { !$0.isEmpty }
  }
  var standardInputIsTerminal: () -> Bool = { isatty(STDIN_FILENO) == 1 }
  /// Asks a yes/no question on the terminal.
  var confirm: (String) -> Bool = { question in
    writeUpgradeNotice(question + " [y/N] ", terminator: "")
    return ["y", "yes"].contains((readLine() ?? "").lowercased())
  }
  var processRunner: any UserProductProcessRunning = FoundationUserProductProcessRunner()
  var notice: (String) -> Void = { writeUpgradeNotice($0) }
}

private func writeUpgradeNotice(_ text: String, terminator: String = "\n") {
  FileHandle.standardError.write(Data((text + terminator).utf8))
}

/// `powervpn upgrade [--yes]`: `brew upgrade`, then the root install of the
/// native backend if the new keg changed it.
///
/// A formula cannot use sudo, so Homebrew alone cannot do the second step. It
/// also disconnects every session, so it asks first unless `--yes` is given.
/// Without a terminal it stops before sudo and names the command instead. sudo
/// talks to the terminal itself; powervpn never sees the password.
func runUpgradeCommand(
  _ arguments: [String], dependencies: UpgradeDependencies = UpgradeDependencies()
) -> UserProductCommandResult {
  guard arguments == ["upgrade"] || arguments == ["upgrade", "--yes"] else {
    return .failure("usage: powervpn upgrade [--yes]", exitCode: 64)
  }
  guard dependencies.effectiveUserID != 0 else {
    return .failure(
      "powervpn upgrade: run it without sudo; it asks for sudo itself when needed", exitCode: 77,
      next: "powervpn upgrade")
  }
  guard let prefix = dependencies.payload?.homebrewPrefix else {
    return .failure(
      "powervpn upgrade: this powervpn was not installed by Homebrew", exitCode: 77,
      next: "in the source checkout run git pull, build again, then sudo scripts/native/install.sh")
  }

  // Everything after `brew upgrade` goes through the linked CLI: this process
  // is the old version, and Homebrew may already have deleted its keg.
  let cli = prefix + "/bin/powervpn"
  func run(
    _ executable: String, _ arguments: [String], _ io: UserProductProcessIO
  ) -> UserProductProcessResult {
    dependencies.processRunner.run(executable: executable, arguments: arguments, io: io)
  }

  // The full name makes Homebrew refresh this tap every five minutes instead
  // of once a day.
  let brew = run(prefix + "/bin/brew", ["upgrade", "hhh2210/powervpn/powervpn"], .inherited)
  guard brew.started, brew.exitCode == 0 else {
    return .failure(
      "powervpn upgrade: brew upgrade failed; nothing else was changed", exitCode: 75,
      next: "fix what brew reports above, then run powervpn upgrade again")
  }
  let version = run(cli, ["--version"], .captured)
  guard version.started, version.exitCode == 0 else {
    return .failure(
      "powervpn upgrade: \(cli) does not run after brew upgrade", exitCode: 77,
      next: "brew reinstall hhh2210/powervpn/powervpn")
  }
  let installed = version.output.trimmingCharacters(in: .whitespacesAndNewlines)
  dependencies.notice(
    installed == powervpnVersion
      ? "powervpn \(installed) is the latest version"
      : "powervpn \(powervpnVersion) -> \(installed)")

  // Not set up yet, or the vendor backend: installing it is not an upgrade.
  guard dependencies.backendInstalled() else {
    return .success("Native backend: not installed, nothing to update\n")
  }
  let upToDate = "Native backend: up to date (powervpn \(installed))\n"
  let status = run(cli, ["native", "status"], .captured)
  if status.started, status.exitCode == 0 { return .success(upToDate) }
  guard status.started, status.exitCode == 1 else {
    return .failure(
      "powervpn upgrade: could not check the native backend", exitCode: 77,
      next: "powervpn native status")
  }

  let install = NativeBundledPayload.sudoCommand("install", invokedAs: cli)
  guard dependencies.standardInputIsTerminal() else {
    return .failure(
      "powervpn upgrade: the native backend needs an update, and sudo needs a terminal;"
        + " it disconnects the current session", exitCode: 77, next: install)
  }
  if arguments.last != "--yes", dependencies.sessionLive() != false {
    guard
      dependencies.confirm(
        "The native backend needs an update, which disconnects the current session. Update it now?")
    else {
      return .failure(
        "powervpn upgrade: the native backend was not updated", exitCode: 77, next: install)
    }
  } else {
    dependencies.notice("The native backend needs an update.")
  }
  let sudo = run("/usr/bin/sudo", [cli, "native", "install"], .inherited)
  guard sudo.started, sudo.exitCode == 0,
    run(cli, ["native", "status"], .captured).exitCode == 0
  else {
    return .failure(
      "powervpn upgrade: the native backend was not updated", exitCode: 77, next: install)
  }
  return .success(upToDate)
}
