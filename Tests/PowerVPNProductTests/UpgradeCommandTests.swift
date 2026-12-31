import Darwin
import Foundation
import Testing

@testable import PowerVPNCLI
@testable import PowerVPNCore

/// Answers `brew`, the new CLI and `sudo` without running any of them.
private final class UpgradeRunner: UserProductProcessRunning, @unchecked Sendable {
  struct Call: Equatable {
    let executable: String
    let arguments: [String]
    let io: UserProductProcessIO
  }

  private let lock = NSLock()
  private var recorded: [Call] = []
  private var backendStatus: [Int32]
  private let brewExit: Int32
  private let version: String
  private let sudoExit: Int32

  /// `backendStatus`: the exit codes of successive `powervpn native status` runs.
  init(brew: Int32 = 0, version: String = "9.9.9", backendStatus: [Int32] = [0], sudo: Int32 = 0) {
    brewExit = brew
    self.version = version
    self.backendStatus = backendStatus
    sudoExit = sudo
  }

  var calls: [Call] { lock.withLock { recorded } }

  func run(
    executable: String, arguments: [String], io: UserProductProcessIO
  ) -> UserProductProcessResult {
    let call = Call(executable: executable, arguments: arguments, io: io)
    return lock.withLock {
      recorded.append(call)
      let (code, output): (Int32, String) =
        switch call {
        case Self.brew: (brewExit, "")
        case Self.version: (0, version + "\n")
        case Self.status: (backendStatus.removeFirst(), "")
        case Self.sudo: (sudoExit, "")
        default: (99, "")
        }
      return UserProductProcessResult(started: true, exitCode: code, output: output)
    }
  }

  // `opt`, not `bin`: an unlinked formula leaves `bin/powervpn` missing or to
  // another install, and sudo must not run that one.
  static let cli = "/opt/homebrew/opt/powervpn/bin/powervpn"
  // brew and sudo ask on the terminal, so they need `inherited`.
  static let brew = Call(
    executable: "/opt/homebrew/bin/brew", arguments: ["upgrade", "hhh2210/powervpn/powervpn"],
    io: .inherited)
  static let version = Call(executable: cli, arguments: ["--version"], io: .captured)
  static let status = Call(executable: cli, arguments: ["native", "status"], io: .captured)
  static let sudo = Call(
    executable: "/usr/bin/sudo", arguments: [cli, "native", "install"], io: .inherited)
}

@Suite struct UpgradeCommandTests {
  private static let keg = NativeBundledPayload(
    directory: "/opt/homebrew/Cellar/powervpn/0.3.0/libexec/powervpn-native")
  private static let nextInstall = "next: sudo \(UpgradeRunner.cli) native install\n"

  /// The answers a user gives on the terminal, and what was printed.
  private final class Terminal {
    var questions: [String] = []
    var notices: [String] = []
  }

  private func upgrade(
    _ runner: UpgradeRunner, _ arguments: [String] = ["upgrade"],
    payload: NativeBundledPayload? = keg, user: uid_t = 501, backendInstalled: Bool = true,
    terminal: Bool = true, answer: Bool = true,
    record: Terminal = Terminal()
  ) -> UserProductCommandResult {
    runUpgradeCommand(
      arguments,
      dependencies: UpgradeDependencies(
        payload: payload, effectiveUserID: user, backendInstalled: { backendInstalled },
        standardInputIsTerminal: { terminal },
        confirm: {
          record.questions.append($0)
          return answer
        },
        processRunner: runner, notice: { record.notices.append($0) }))
  }

  @Test func anUnchangedBackendNeedsNoSudo() {
    let runner = UpgradeRunner(backendStatus: [0])
    let record = Terminal()
    let result = upgrade(runner, record: record)
    #expect(result == .success("Native backend: up to date (powervpn 9.9.9)\n"))
    #expect(runner.calls == [UpgradeRunner.brew, UpgradeRunner.version, UpgradeRunner.status])
    #expect(record.questions.isEmpty)
    #expect(record.notices == ["powervpn \(powervpnVersion) -> 9.9.9"])
  }

  @Test func anUnchangedVersionIsNotReportedAsAnUpgrade() {
    let record = Terminal()
    _ = upgrade(UpgradeRunner(version: powervpnVersion), record: record)
    #expect(record.notices == ["powervpn \(powervpnVersion) (unchanged)"])
  }

  /// It asks even when no session is up: another command could start one while
  /// the user types the password.
  @Test func aChangedBackendIsInstalledOnlyAfterAYes() {
    let accepted = UpgradeRunner(backendStatus: [1, 0])
    let record = Terminal()
    #expect(upgrade(accepted, record: record).exitCode == 0)
    #expect(accepted.calls.suffix(2) == [UpgradeRunner.sudo, UpgradeRunner.status])
    #expect(record.questions.count == 1)
    #expect(record.questions.first?.contains("disconnects any running session") == true)

    let declined = UpgradeRunner(backendStatus: [1])
    let result = upgrade(declined, answer: false)
    #expect(result.exitCode == 77)
    #expect(result.standardError.hasSuffix(Self.nextInstall))
    #expect(!declined.calls.contains(UpgradeRunner.sudo))
  }

  @Test func yesSkipsTheQuestion() {
    let runner = UpgradeRunner(backendStatus: [1, 0])
    let record = Terminal()
    let result = upgrade(runner, ["upgrade", "--yes"], record: record)
    #expect(result.exitCode == 0)
    #expect(runner.calls.contains(UpgradeRunner.sudo))
    #expect(record.questions.isEmpty)
  }

  /// An agent or a script gets the command to pass on; nothing waits for input.
  @Test(arguments: [["upgrade"], ["upgrade", "--yes"]])
  func withoutATerminalItStopsBeforeSudo(_ arguments: [String]) {
    let runner = UpgradeRunner(backendStatus: [1])
    let record = Terminal()
    let result = upgrade(runner, arguments, terminal: false, record: record)
    #expect(result.exitCode == 77)
    #expect(result.standardError.hasSuffix(Self.nextInstall))
    #expect(!runner.calls.contains(UpgradeRunner.sudo))
    #expect(record.questions.isEmpty)
  }

  @Test func aFailedBrewUpgradeChangesNothingElse() {
    let runner = UpgradeRunner(brew: 1)
    #expect(upgrade(runner).exitCode == 75)
    #expect(runner.calls == [UpgradeRunner.brew])
  }

  /// A wrong password, or an install that sudo ran but that did not take.
  @Test(arguments: [(1, [1]), (0, [1, 1])] as [(Int32, [Int32])])
  func aFailedRootInstallIsNotReportedAsDone(_ sudo: Int32, _ status: [Int32]) {
    let result = upgrade(UpgradeRunner(backendStatus: status, sudo: sudo))
    #expect(result.exitCode == 77)
    #expect(result.standardOutput.isEmpty)
    #expect(result.standardError.hasSuffix(Self.nextInstall))
  }

  @Test func aBackendThatWasNeverInstalledIsLeftAlone() {
    let runner = UpgradeRunner()
    let result = upgrade(runner, backendInstalled: false)
    #expect(result == .success("Native backend: not installed, nothing to update\n"))
    #expect(runner.calls == [UpgradeRunner.brew, UpgradeRunner.version])
  }

  @Test func refusesRootOtherInstallsAndUnknownArguments() {
    let runner = UpgradeRunner()
    #expect(upgrade(runner, user: 0).exitCode == 77)
    #expect(upgrade(runner, payload: nil).exitCode == 77)
    let checkout = NativeBundledPayload(directory: "/Users/u/powervpn/libexec/powervpn-native")
    #expect(upgrade(runner, payload: checkout).exitCode == 77)
    #expect(upgrade(runner, ["upgrade", "--force"]).exitCode == 64)
    #expect(upgrade(runner, ["upgrade", "--yes", "now"]).exitCode == 64)
    #expect(runner.calls.isEmpty)
  }

  @Test func findsTheHomebrewPrefixOnlyInACellar() {
    #expect(Self.keg.homebrewPrefix == "/opt/homebrew")
    for directory in [
      "/Cellar/powervpn/1/libexec", "/opt/powervpn/1/libexec/powervpn-native", "relative",
    ] {
      #expect(NativeBundledPayload(directory: directory).homebrewPrefix == nil)
    }
  }
}

@Suite struct ForegroundProcessTests {
  /// In a group of its own the child would be stopped at its first question on
  /// the terminal: ssh's host key and password, sudo's password.
  @Test func anInteractiveChildStaysInOurProcessGroup() {
    let sameGroup = "exit(getpgrp() == $ARGV[0] ? 0 : 1)"
    for io in [UserProductProcessIO.inherited, .inheritedIgnoringInterrupts] {
      let result = FoundationUserProductProcessRunner().run(
        executable: "/usr/bin/perl", arguments: ["-e", sameGroup, "\(getpgrp())"], io: io)
      #expect(result == UserProductProcessResult(started: true, exitCode: 0, output: ""))
    }
  }

  @Test func reportsExitCodesSignalsAndAMissingExecutable() {
    #expect(runForegroundProcess("/bin/sh", ["-c", "exit 42"]) == 42)
    #expect(runForegroundProcess("/bin/sh", ["-c", "kill -TERM $$"]) == 128 + SIGTERM)
    #expect(runForegroundProcess("/nonexistent/powervpn-test", []) == nil)
  }

  /// Ctrl-\ reaches the process that owns the tunnel too, and must clean up
  /// like Ctrl-C instead of leaving the route, the SA and the Portal login.
  /// Real signals are not sent here: other tests in this process change the
  /// same signal handlers at the same time.
  @Test func ctrlBackslashIsATunnelOwnerSignal() {
    #expect(Set(tunnelOwnerSignals) == [SIGHUP, SIGINT, SIGQUIT, SIGTERM])
  }
}
