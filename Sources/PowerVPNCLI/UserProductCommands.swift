import Darwin
import Foundation
import PowerVPNCore
import PowerVPNPortal
import PowerVPNProduct

enum UserProductCommandError: Error, Equatable, CustomStringConvertible {
  case invalidArguments(String)

  var description: String {
    switch self {
    case .invalidArguments(let usage): usage
    }
  }
}

struct UserProductCommandResult: Equatable, Sendable {
  let standardOutput: String
  let standardError: String
  let exitCode: Int32
  /// Set by `up` when the server refused the master's SSH login, so `run` need not parse stderr.
  var sshRejection: UserProductSSHRejection? = nil

  static func success(_ output: String = "") -> Self {
    Self(standardOutput: output, standardError: "", exitCode: 0)
  }

  /// Every product failure ends with a `next:` line naming the one action to take.
  /// Without an explicit `next`, the action is the message's own "Run `powervpn …`" hint.
  static func failure(_ error: String, exitCode: Int32 = 69, next: String? = nil) -> Self {
    let action = next ?? userProductNextAction(in: error)
    let text = action.map { "\(error)\nnext: \($0)" } ?? error
    return Self(standardOutput: "", standardError: text + "\n", exitCode: exitCode)
  }

  static func sshRejected(_ rejection: UserProductSSHRejection, target: UserProductTarget) -> Self {
    var result = failure(
      rejection.message(target: target), exitCode: 77, next: rejection.next(target: target))
    result.sshRejection = rejection
    return result
  }
}

func userProductNextAction(in message: String) -> String? {
  guard let open = message.range(of: "run `powervpn ", options: .caseInsensitive),
    let close = message[open.upperBound...].firstIndex(of: "`")
  else { return nil }
  return "powervpn " + message[open.upperBound..<close]
}

struct UserProductCommandDependencies: Sendable {
  let loadConfiguration: @Sendable () throws -> PowerVPNTargetsConfiguration
  let processRunner: any UserProductProcessRunning
  let stateStore: UserProductSessionStateStore
  let executablePath: String
  let mutationLeaseAvailable: @Sendable () -> Bool
  let acquireMutationLease: @Sendable () throws -> any ProductMutationLeaseHolding
  let systemStatus: @Sendable () -> PowerVPNStatus
  let proxyRunner: @Sendable ([String]) async throws -> ProxyCommandResult
  let sessionProxyRunner: @Sendable ([String], String) async throws -> ProxyCommandResult
  let recoveryRunner:
    @Sendable (
      ProductCleanupRecoveryRequest, PowerVPNTargetsConfiguration,
      ProductCleanupRecoveryRuntime.CommitRecovered
    ) async -> ProductCleanupRecoveryReport
  let credentialFileSafe: @Sendable () -> Bool
  let helperArtifactSafe: @Sendable () -> Bool
  let vendorLogFinding: @Sendable () -> VendorLogFinding
  let vendorQuiescent: @Sendable () async -> Bool
  let signalMonitorFactory: CLISignalMonitorFactory
  let sleepMilliseconds: @Sendable (Int) async -> Void
  let cleanupPollLimit: Int
  let nativeBackendFailure: @Sendable () -> NativeTunnelFailure?
  let nativeRecoverStale: @Sendable (PowerVPNTargetsConfiguration) async -> Bool
  /// nil unless a Homebrew keg ships the native payload; false when the root
  /// install no longer matches it (a `brew upgrade` changed the helper/runtime).
  let nativeInstallCurrent: @Sendable () -> Bool?
  /// One probe of the native session of a target, by a process that does not
  /// own it.
  let nativeTunnelLiveness: @Sendable (String) async -> NativeTunnelLiveness
  /// One line in the native attempts log.
  let nativeAttemptNote: @Sendable (String) -> Void

  init(
    loadConfiguration: @escaping @Sendable () throws -> PowerVPNTargetsConfiguration = {
      try PowerVPNTargetsConfiguration.currentMachine()
    },
    processRunner: any UserProductProcessRunning = FoundationUserProductProcessRunner(),
    stateStore: UserProductSessionStateStore = UserProductSessionStateStore(),
    executablePath: String = UserProductCommandDependencies.currentExecutablePath,
    mutationLeaseAvailable: @escaping @Sendable () -> Bool = {
      do {
        let lease = try ProductMutationLease.acquireCurrentMachine()
        withExtendedLifetime(lease) {}
        return true
      } catch {
        return false
      }
    },
    acquireMutationLease: @escaping @Sendable () throws -> any ProductMutationLeaseHolding = {
      try ProductMutationLease.acquireCurrentMachine()
    },
    systemStatus: @escaping @Sendable () -> PowerVPNStatus = {
      SystemInspector().status()
    },
    proxyRunner: (@Sendable ([String]) async throws -> ProxyCommandResult)? = nil,
    recoveryRunner:
      @escaping @Sendable (
        ProductCleanupRecoveryRequest, PowerVPNTargetsConfiguration,
        ProductCleanupRecoveryRuntime.CommitRecovered
      ) async -> ProductCleanupRecoveryReport = { request, configuration, commit in
        await ProductCleanupRecoveryRuntime(configuration: configuration).run(
          request,
          commitRecovered: commit
        )
      },
    credentialFileSafe: @escaping @Sendable () -> Bool = {
      protectedUserFileIsSafe(
        ("~/.config/powervpn/credentials.env" as NSString).expandingTildeInPath
      )
    },
    helperArtifactSafe: @escaping @Sendable () -> Bool = {
      protectedRootExecutableIsSafe(
        "/Library/PrivilegedHelperTools/com.leadsec.charon-xpc"
      )
    },
    vendorLogFinding: @escaping @Sendable () -> VendorLogFinding = {
      InstalledBoundedVendorXPCPreflightChecker.installedVendorLogFinding()
    },
    vendorQuiescent: @escaping @Sendable () async -> Bool = {
      let generation = await InstalledBoundedVendorHelperGenerationObserver().observe(
        timeoutMilliseconds: 2_000
      )
      let evidence = await InstalledBoundedVendorXPCPreflightChecker().check(
        generation: generation,
        timeoutMilliseconds: 2_000
      )
      return evidence.guiProcessAbsent && evidence.helperProcessAbsent
        && evidence.otherVendorHelperProcessesAbsent && evidence.helperLaunchdInactive
    },
    signalMonitorFactory: @escaping CLISignalMonitorFactory = {
      DarwinCLISignalMonitor()
    },
    sleepMilliseconds: @escaping @Sendable (Int) async -> Void = { milliseconds in
      try? await Task.sleep(for: .milliseconds(milliseconds))
    },
    cleanupPollLimit: Int = 140,
    nativeBackendFailure: @escaping @Sendable () -> NativeTunnelFailure? = {
      NativeTunnel.backendAvailable()
    },
    nativeRecoverStale: @escaping @Sendable (PowerVPNTargetsConfiguration) async -> Bool = {
      await NativeTunnel.recoverStale(configuration: $0)
    },
    nativeInstallCurrent: @escaping @Sendable () -> Bool? = {
      NativeBundledPayload.current?.matchesInstalled()
    },
    nativeTunnelLiveness: @escaping @Sendable (String) async -> NativeTunnelLiveness = {
      await NativeTunnel.liveness(target: $0)
    },
    nativeAttemptNote: @escaping @Sendable (String) -> Void = { NativeAttemptLog.note($0) }
  ) {
    self.loadConfiguration = loadConfiguration
    self.processRunner = processRunner
    self.stateStore = stateStore
    self.executablePath = executablePath
    self.mutationLeaseAvailable = mutationLeaseAvailable
    self.acquireMutationLease = acquireMutationLease
    self.systemStatus = systemStatus
    self.proxyRunner = proxyRunner ?? { try await runCurrentMachineProxyCommand($0) }
    self.sessionProxyRunner = { arguments, sessionID in
      if let proxyRunner { return try await proxyRunner(arguments) }
      return try await runCurrentMachineProxyCommand(
        arguments,
        sessionStillOwned: { backend in
          guard let state = try? stateStore.load() else { return false }
          return state.sessionID == sessionID && state.originatingBackend == backend
            && (state.phase == .connecting || state.phase == .connected)
        })
    }
    self.recoveryRunner = recoveryRunner
    self.credentialFileSafe = credentialFileSafe
    self.helperArtifactSafe = helperArtifactSafe
    self.vendorLogFinding = vendorLogFinding
    self.vendorQuiescent = vendorQuiescent
    self.signalMonitorFactory = signalMonitorFactory
    self.sleepMilliseconds = sleepMilliseconds
    self.cleanupPollLimit = cleanupPollLimit
    self.nativeBackendFailure = nativeBackendFailure
    self.nativeRecoverStale = nativeRecoverStale
    self.nativeInstallCurrent = nativeInstallCurrent
    self.nativeTunnelLiveness = nativeTunnelLiveness
    self.nativeAttemptNote = nativeAttemptNote
  }

  private static var currentExecutablePath: String {
    if let path = Bundle.main.executableURL?.path, path.hasPrefix("/") { return path }
    let argument = CommandLine.arguments[0]
    if argument.hasPrefix("/") { return argument }
    return URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
      .appendingPathComponent(argument).standardized.path
  }
}

struct UserProductTarget: Sendable {
  let key: String
  let host: String
  let user: String
  let resource: String
}

private enum UserProductConnectionState: String, Encodable {
  case disconnected
  case connecting
  case connected
  case disconnecting
  case cleanupFailed = "cleanup_failed"
}

private struct UserProductStatusReport: Encodable {
  let schemaVersion = 2
  let state: UserProductConnectionState
  let target: String?
  let sessionActive: Bool
  let ownerPID: Int?
  let thuReady: Bool
  let previousCleanupVerified: Bool?
  let originalCleanupReceipt: UserProductOriginalCleanupReceipt?
  let recoveryVerified: Bool
  let recoveryBasis: String?
  let recoveryReceipt: UserProductRecoveryReceipt?
  let warning: String?
  let containsSecrets = false
}

private struct UserProductDoctorReport: Encodable {
  let schemaVersion = 2
  let ready: Bool
  let targetConfigurationSafe: Bool
  let credentialFileSafe: Bool
  let helperInstalled: Bool
  let vendorLogSafe: Bool?
  let sessionCleanupSafe: Bool
  let previousCleanupVerified: Bool?
  let originalCleanupReceipt: UserProductOriginalCleanupReceipt?
  let recoveryVerified: Bool
  let recoveryBasis: String?
  let recoveryReceipt: UserProductRecoveryReceipt?
  let blocker: String?
  let nextAction: String?
  let warning: String?
  let containsSecrets = false
}

func runCurrentMachineUserProductCommand(
  _ arguments: [String],
  dependencies: UserProductCommandDependencies = UserProductCommandDependencies()
) async throws -> UserProductCommandResult {
  guard let command = arguments.first else {
    return try await runUserProductStatus(arguments: ["status"], dependencies: dependencies)
  }
  switch command {
  case "run":
    return try await runUserProductRun(arguments: arguments, dependencies: dependencies)
  case "ssh":
    return try await runUserProductSSH(arguments: arguments, dependencies: dependencies)
  case "up":
    return try await runUserProductUp(arguments: arguments, dependencies: dependencies)
  case "down":
    return try await runUserProductDown(arguments: arguments, dependencies: dependencies)
  case "status":
    return try await runUserProductStatus(arguments: arguments, dependencies: dependencies)
  case "doctor":
    return try runUserProductDoctor(arguments: arguments, dependencies: dependencies)
  case "recovery":
    return try await runUserProductRecovery(arguments: arguments, dependencies: dependencies)
  case "repair":
    return try await runUserProductRepair(arguments: arguments, dependencies: dependencies)
  case "internal-proxy":
    return try await runInternalProductProxy(
      arguments: arguments,
      sessionID: nil,
      dependencies: dependencies
    )
  case "internal-session-proxy":
    guard arguments.count == 5,
      UUID(uuidString: arguments[1]) != nil
    else {
      throw UserProductCommandError.invalidArguments("internal command rejected")
    }
    return try await runInternalProductProxy(
      arguments: [arguments[0], arguments[2], arguments[3], arguments[4]],
      sessionID: arguments[1],
      dependencies: dependencies
    )
  default:
    throw UserProductCommandError.invalidArguments("unknown product command: \(command)")
  }
}

private func runUserProductSSH(
  arguments: [String],
  dependencies: UserProductCommandDependencies
) async throws -> UserProductCommandResult {
  guard arguments.count >= 2 else {
    throw UserProductCommandError.invalidArguments(
      "usage: powervpn ssh <target> [-- <remote command>]"
    )
  }
  let remoteCommand: [String]
  if arguments.count == 2 {
    remoteCommand = []
  } else {
    guard arguments[2] == "--", arguments.count >= 4 else {
      throw UserProductCommandError.invalidArguments(
        "usage: powervpn ssh <target> [-- <remote command>]"
      )
    }
    remoteCommand = Array(arguments.dropFirst(3))
  }
  let target = try resolveUserProductTarget(arguments[1], dependencies: dependencies)
  let commandLock: UserProductSessionCommandLock
  do {
    commandLock = try dependencies.stateStore.acquireCommandLock()
  } catch UserProductSessionStoreError.busy {
    return .failure(
      "PowerVPN: another session command is already running.", exitCode: 75,
      next: "retry the same command in a few seconds")
  }
  defer { withExtendedLifetime(commandLock) {} }

  if let existing = try dependencies.stateStore.load() {
    if checkMaster(existing, dependencies: dependencies).exitCode == 0 {
      guard existing.target == target.key else {
        return .failure(
          "PowerVPN: already connected to \(existing.target). Run `powervpn down` first."
        )
      }
      let result = dependencies.processRunner.run(
        executable: "/usr/bin/ssh",
        arguments: UserProductSSHArguments.useMaster(
          target: target.key,
          controlPath: existing.controlPath,
          remoteCommand: remoteCommand
        ),
        io: .inherited
      )
      return result.started
        ? UserProductCommandResult(
          standardOutput: "", standardError: "", exitCode: result.exitCode)
        : .failure("PowerVPN: could not start /usr/bin/ssh.", exitCode: 70)
    }
    if existing.originatingBackend == .native, existing.cleanupVerified != true {
      if let failure = try await clearNativeLeftovers(
        existing, removeState: true, dependencies: dependencies)
      {
        return failure
      }
    } else if existing.terminal, existing.reconnectPermitted {
      _ = try dependencies.stateStore.remove(sessionID: existing.sessionID)
    } else {
      return .failure(
        "PowerVPN: another session is starting, cleaning up, or quarantined. Run `powervpn status`."
      )
    }
  }

  let sessionID = UUID().uuidString.lowercased()
  var initial = UserProductSessionState(
    sessionID: sessionID,
    target: target.key,
    controlPath: dependencies.stateStore.directory
      .appendingPathComponent("ephemeral-\(sessionID).sock").path,
    phase: .connecting,
    backend: try dependencies.loadConfiguration().backend
  )
  initial.proxyStarted = false
  try dependencies.stateStore.save(initial)
  let result = dependencies.processRunner.run(
    executable: "/usr/bin/ssh",
    arguments: UserProductSSHArguments.ephemeral(
      target: target.key,
      executablePath: dependencies.executablePath,
      sessionID: sessionID,
      remoteCommand: remoteCommand
    ),
    // The proxy cleans up after Ctrl-C; stay to report its receipt.
    io: .inheritedIgnoringInterrupts
  )
  guard result.started else {
    _ = try dependencies.stateStore.remove(sessionID: sessionID)
    return .failure("PowerVPN: could not start /usr/bin/ssh.", exitCode: 70)
  }
  var proxyNeverStarted = false
  _ = try dependencies.stateStore.update(sessionID: sessionID) {
    guard $0.phase == .connecting else { return }
    $0.phase = .disconnecting
    proxyNeverStarted = $0.proxyStarted == false
  }
  if proxyNeverStarted {
    // A configuration error or an early Ctrl-C ended ssh first. A proxy that
    // starts only now sees the phase and refuses.
    _ = try dependencies.stateStore.remove(sessionID: sessionID)
    return UserProductCommandResult(
      standardOutput: "", standardError: "", exitCode: result.exitCode)
  }
  if let final = await waitForSessionReceipt(sessionID: sessionID, dependencies: dependencies) {
    if final.cleanupVerified == true {
      _ = try dependencies.stateStore.remove(sessionID: sessionID)
      return UserProductCommandResult(
        standardOutput: "",
        standardError: "",
        exitCode: result.exitCode
      )
    }
    if final.nativeLocalRecoveryVerified == true, final.reconnectPermitted {
      _ = try dependencies.stateStore.archiveNativeRecoveryAndRemove(expected: final)
      return UserProductCommandResult(
        standardOutput: "",
        standardError:
          "PowerVPN: local cleanup verified; Portal logout remains unverified (receipt archived).\n",
        exitCode: result.exitCode)
    }
    return .failure(
      userProductFailureMessage(final.failure), exitCode: 74,
      next: userProductFailureNext(final.failure))
  }
  _ = try dependencies.stateStore.update(sessionID: sessionID) {
    $0.phase = .failed
    $0.cleanupVerified = false
    $0.failure = "cleanup_receipt_missing"
  }
  return .failure(
    "PowerVPN: SSH ended, but the cleanup receipt did not arrive. Reconnect is blocked.",
    exitCode: 74
  )
}

func runUserProductUp(
  arguments: [String],
  dependencies: UserProductCommandDependencies
) async throws -> UserProductCommandResult {
  guard arguments.count == 2 else {
    throw UserProductCommandError.invalidArguments("usage: powervpn up <target>")
  }
  let commandLock: UserProductSessionCommandLock
  do {
    commandLock = try dependencies.stateStore.acquireCommandLock()
  } catch UserProductSessionStoreError.busy {
    return .failure(
      "PowerVPN: another session command is already running.", exitCode: 75,
      next: "retry the same command in a few seconds")
  }
  defer { withExtendedLifetime(commandLock) {} }
  let target = try resolveUserProductTarget(arguments[1], dependencies: dependencies)
  guard
    let sshConfiguration = effectiveSSHConfiguration(
      target: target,
      dependencies: dependencies
    )
  else {
    return .failure(
      "PowerVPN: SSH target '\(target.key)' does not match targets.json or lacks ControlMaster configuration.",
      next:
        "fix `Host \(target.key)` in ~/.ssh/config (HostName/User as in targets.json, ControlMaster auto, ControlPath under ~/.ssh/)"
    )
  }

  if let existing = try dependencies.stateStore.load() {
    let check = checkMaster(existing, dependencies: dependencies)
    if check.exitCode == 0 {
      if existing.target == target.key {
        return .success(
          "PowerVPN: connected\nTarget: \(target.key)\nSession: already active\n"
        )
      }
      return .failure(
        "PowerVPN: already connected to \(existing.target). Run `powervpn down` first."
      )
    }
    if existing.originatingBackend == .native, existing.cleanupVerified != true {
      if let failure = try await clearNativeLeftovers(
        existing, removeState: true, dependencies: dependencies)
      {
        return failure
      }
    } else if existing.terminal, existing.reconnectPermitted {
      _ = try dependencies.stateStore.remove(sessionID: existing.sessionID)
    } else if existing.terminal {
      return .failure(
        "PowerVPN: the previous session did not prove cleanup. Run `powervpn recovery inspect --json`.",
        exitCode: 74
      )
    } else if dependencies.mutationLeaseAvailable() {
      _ = try dependencies.stateStore.update(sessionID: existing.sessionID) {
        $0.phase = .failed
        $0.cleanupVerified = false
        $0.failure = "stale_session_cleanup_unverified"
      }
      return .failure(
        "PowerVPN: a stale session was detected, but cleanup cannot be proven. Run `powervpn recovery inspect --json`.",
        exitCode: 74
      )
    } else {
      return .failure(
        "PowerVPN: the previous session is still starting or cleaning up. Run `powervpn status`."
      )
    }
  }

  let foreign = dependencies.processRunner.run(
    executable: "/usr/bin/ssh",
    arguments: UserProductSSHArguments.checkMaster(
      target: target.key,
      controlPath: sshConfiguration.controlPath
    ),
    io: .captured
  )
  if foreign.exitCode == 0 {
    return .failure(
      "PowerVPN: an existing SSH ControlMaster for \(target.key) is not owned by PowerVPN. Close it before `powervpn up`.",
      next: "ssh -S \(sshConfiguration.controlPath) -O exit \(target.key)"
    )
  }
  guard removeOwnedStaleControlSocket(sshConfiguration.controlPath) else {
    return .failure(
      "PowerVPN: the configured SSH control socket is unsafe or cannot be recovered.",
      next: "remove or fix \(sshConfiguration.controlPath), then retry")
  }

  let sessionID = UUID().uuidString.lowercased()
  var connecting = UserProductSessionState(
    sessionID: sessionID,
    target: target.key,
    controlPath: sshConfiguration.controlPath,
    phase: .connecting,
    backend: try dependencies.loadConfiguration().backend
  )
  // The master's ProxyCommand is this same executable, so it has the watchdog.
  if connecting.originatingBackend == .native { connecting.tunnelWatchdog = true }
  try dependencies.stateStore.save(connecting)

  let diagnosticLog = UserProductSSHDiagnosticPipe.create()
  defer { diagnosticLog?.close() }
  let launch = dependencies.processRunner.run(
    executable: "/usr/bin/ssh",
    arguments: UserProductSSHArguments.startMaster(
      target: target.key,
      controlPath: sshConfiguration.controlPath,
      executablePath: dependencies.executablePath,
      sessionID: sessionID,
      logsToStandardOutput: diagnosticLog != nil
    ),
    io: diagnosticLog.map { .outputOnly(to: $0.writer) } ?? .discarded
  )
  guard launch.started, launch.exitCode == 0 else {
    // 255 is ssh's own failure; a refused login or host key is not worth a retry.
    let rejection =
      launch.exitCode == 255
      ? diagnosticLog?.rejection() : nil
    // The proxy publishes its own receipt when ssh stops it, possibly right now. Decide under the
    // state lock: keep a receipt that already arrived, otherwise mark cleanup unverified.
    var receipt: UserProductSessionState?
    _ = try dependencies.stateStore.update(sessionID: sessionID) {
      if $0.terminal {
        receipt = $0
        return
      }
      $0.phase = .failed
      $0.cleanupVerified = false
      $0.failure = "ssh_master_start_cleanup_unverified"
    }
    if let receipt {
      let exitCode: Int32 =
        receipt.cleanupVerified != true ? 74 : (receipt.failure == "cancelled" ? 130 : 69)
      // ssh itself stops the ProxyCommand when the login fails, so a cancelled proxy does not
      // outrank the refusal; unverified cleanup does.
      if exitCode != 74, let rejection {
        return .sshRejected(rejection, target: target)
      }
      return .failure(
        userProductFailureMessage(receipt.failure),
        exitCode: exitCode,
        next: userProductFailureNext(receipt.failure))
    }
    if let rejection {
      return .sshRejected(rejection, target: target)
    }
    return .failure(
      "PowerVPN: SSH master did not start. Check SSH keys and run `powervpn doctor --json`."
    )
  }

  let readiness = checkMaster(connecting, dependencies: dependencies)
  guard readiness.exitCode == 0 else {
    if let final = try dependencies.stateStore.load(), final.sessionID == sessionID,
      final.terminal
    {
      return .failure(
        userProductFailureMessage(final.failure),
        exitCode: final.cleanupVerified != true ? 74 : (final.failure == "cancelled" ? 130 : 69),
        next: userProductFailureNext(final.failure))
    }
    return .failure(
      "PowerVPN: session startup has not reached READY. Run `powervpn status`."
    )
  }
  let ownerPID = userProductMasterPID(readiness.output)
  _ = try dependencies.stateStore.update(sessionID: sessionID) { state in
    if state.phase == .connecting {
      state.phase = .connected
      state.ownerPID = ownerPID
    }
  }
  return .success(
    "PowerVPN: connected\nTarget: \(target.key)\nSession: active\nSSH: ssh \(target.key)\n"
  )
}

private func runUserProductDown(
  arguments: [String],
  dependencies: UserProductCommandDependencies
) async throws -> UserProductCommandResult {
  guard arguments.count == 1 else {
    throw UserProductCommandError.invalidArguments("usage: powervpn down")
  }
  let commandLock: UserProductSessionCommandLock
  do {
    commandLock = try dependencies.stateStore.acquireCommandLock()
  } catch UserProductSessionStoreError.busy {
    return .failure(
      "PowerVPN: another session command is already running.", exitCode: 75,
      next: "retry the same command in a few seconds")
  }
  defer { withExtendedLifetime(commandLock) {} }
  guard var state = try dependencies.stateStore.load() else {
    return .success("PowerVPN: disconnected\n")
  }
  if state.terminal {
    if state.cleanupVerified == true {
      _ = try dependencies.stateStore.remove(sessionID: state.sessionID)
      return .success("PowerVPN: disconnected\nCleanup: verified\n")
    }
    if state.nativeLocalRecoveryVerified == true, state.reconnectPermitted {
      return nativeLocalRecoveryResult(state.nativeCleanup)
    }
    if state.recoveryReceipt?.permitsReconnect == true {
      return .success(
        "PowerVPN: disconnected\nRecovery: verified cold baseline\nOriginal cleanup: unverified\n"
      )
    }
    if state.originatingBackend == .native {
      if let failure = try await clearNativeLeftovers(state, dependencies: dependencies) {
        return failure
      }
      return nativeLocalRecoveryResult(state.nativeCleanup)
    }
    return .failure(
      "PowerVPN: previous session ended but cleanup was not verified. Run `powervpn recovery inspect --json`.",
      exitCode: 74
    )
  }

  let check = checkMaster(state, dependencies: dependencies)
  if check.exitCode == 0 {
    _ = try dependencies.stateStore.update(sessionID: state.sessionID) {
      $0.phase = .disconnecting
    }
    let stop = dependencies.processRunner.run(
      executable: "/usr/bin/ssh",
      arguments: UserProductSSHArguments.stopMaster(
        target: state.target,
        controlPath: state.controlPath
      ),
      io: .captured
    )
    if !stop.started || stop.exitCode != 0 {
      return .failure(
        "PowerVPN: could not ask the persistent SSH session to stop. Run `powervpn status`."
      )
    }
  }

  for _ in 0..<dependencies.cleanupPollLimit {
    if let current = try dependencies.stateStore.load(), current.sessionID == state.sessionID {
      state = current
      if current.terminal {
        if current.phase == .disconnected, current.cleanupVerified == true {
          _ = try dependencies.stateStore.remove(sessionID: current.sessionID)
          return .success("PowerVPN: disconnected\nCleanup: verified\n")
        }
        if current.nativeLocalRecoveryVerified == true, current.reconnectPermitted {
          return nativeLocalRecoveryResult(current.nativeCleanup)
        }
        return .failure(
          userProductFailureMessage(current.failure), exitCode: 74,
          next: userProductFailureNext(current.failure))
      }
    } else {
      return .failure(
        "PowerVPN: the session cleanup receipt disappeared. Reconnect is blocked.",
        exitCode: 74
      )
    }
    if dependencies.mutationLeaseAvailable(),
      checkMaster(state, dependencies: dependencies).exitCode != 0
    {
      if state.originatingBackend == .native {
        if let failure = try await clearNativeLeftovers(state, dependencies: dependencies) {
          return failure
        }
        return nativeLocalRecoveryResult(state.nativeCleanup)
      }
      _ = try dependencies.stateStore.update(sessionID: state.sessionID) {
        $0.phase = .failed
        $0.cleanupVerified = false
        $0.failure = "stale_session_cleanup_unverified"
      }
      return .failure(
        "PowerVPN: the session owner exited without a cleanup receipt. Reconnect is blocked until diagnostics confirm recovery.",
        exitCode: 74
      )
    }
    await dependencies.sleepMilliseconds(500)
  }
  return .failure(
    "PowerVPN: disconnect is still cleaning up. Run `powervpn status` before reconnecting.",
    exitCode: 74
  )
}

private func runUserProductStatus(
  arguments: [String],
  dependencies: UserProductCommandDependencies
) async throws -> UserProductCommandResult {
  guard arguments == ["status"] || arguments == ["status", "--json"] else {
    throw UserProductCommandError.invalidArguments("usage: powervpn status [--json]")
  }
  let commandLock: UserProductSessionCommandLock?
  do {
    commandLock = try dependencies.stateStore.acquireCommandLock()
  } catch UserProductSessionStoreError.busy {
    commandLock = nil
  }
  defer { withExtendedLifetime(commandLock) {} }
  let json = arguments.last == "--json"
  let configuration = try? dependencies.loadConfiguration()
  let configurationReady = configuration?.productTargetsComplete == true
  let existing = try dependencies.stateStore.load()
  let backend: PowerVPNBackend
  if let existing, !existing.terminal || !existing.reconnectPermitted {
    backend = existing.originatingBackend
  } else {
    backend = configuration?.backend ?? existing?.originatingBackend ?? .vendor
  }
  // Native status must neither display vendor history nor inspect its log.
  let system: PowerVPNStatus? = backend == .vendor ? dependencies.systemStatus() : nil
  var warning: String?
  let report: UserProductStatusReport
  if let state = existing {
    let check =
      state.terminal
      ? UserProductProcessResult(started: true, exitCode: 255, output: "")
      : checkMaster(state, dependencies: dependencies)
    if check.exitCode == 0 {
      let connectionState: UserProductConnectionState
      switch state.phase {
      case .connecting: connectionState = .connecting
      case .disconnecting: connectionState = .disconnecting
      case .connected, .disconnected, .failed: connectionState = .connected
      }
      report = UserProductStatusReport(
        state: connectionState,
        target: state.target,
        sessionActive: true,
        ownerPID: userProductMasterPID(check.output) ?? state.ownerPID,
        thuReady: configurationReady,
        previousCleanupVerified: state.cleanupVerified,
        originalCleanupReceipt: state.originalCleanupReceipt,
        recoveryVerified: state.recoveryReceipt?.permitsReconnect == true,
        recoveryBasis: state.recoveryReceipt?.basis,
        recoveryReceipt: state.recoveryReceipt,
        warning: nil
      )
    } else if commandLock == nil || !dependencies.mutationLeaseAvailable() {
      report = UserProductStatusReport(
        state: state.phase == .disconnecting ? .disconnecting : .connecting,
        target: state.target,
        sessionActive: false,
        ownerPID: state.ownerPID,
        thuReady: configurationReady,
        previousCleanupVerified: state.cleanupVerified,
        originalCleanupReceipt: state.originalCleanupReceipt,
        recoveryVerified: state.recoveryReceipt?.permitsReconnect == true,
        recoveryBasis: state.recoveryReceipt?.basis,
        recoveryReceipt: state.recoveryReceipt,
        warning: "Session owner is starting or cleanup is still running."
      )
    } else {
      let recoveryVerified =
        state.recoveryReceipt?.permitsReconnect == true
        || state.nativeLocalRecoveryVerified == true
      if !state.reconnectPermitted {
        warning =
          state.originatingBackend == .vendor && configuration?.backend == .native
          ? "Previous vendor session cleanup is not verified; native reconnect remains blocked. Run `powervpn recovery inspect --json` for measured vendor recovery."
          : "Previous session ended unexpectedly; cleanup is not verified. Run `powervpn recovery inspect --json`."
      } else if state.nativeLocalRecoveryVerified == true {
        warning =
          state.nativeCleanup?.portalCleanupVerified == true
          ? "Local native recovery is verified; original Portal logout was confirmed."
          : "Local native objects were removed; original Portal logout remains unverified."
      } else if state.cleanupVerified != true, recoveryVerified {
        warning =
          state.originatingBackend == .vendor && configuration?.backend == .native
          ? "Previous vendor cleanup remains unverified; measured vendor recovery permits reconnect."
          : "Original cleanup remains unverified; a measured cold baseline permits recovery."
      }
      if state.cleanupVerified == true {
        _ = try dependencies.stateStore.remove(sessionID: state.sessionID)
      } else if !state.terminal && !recoveryVerified {
        _ = try dependencies.stateStore.update(sessionID: state.sessionID) {
          $0.phase = .failed
          $0.cleanupVerified = false
          $0.failure = "stale_session_cleanup_unverified"
        }
      }
      report = UserProductStatusReport(
        state: state.reconnectPermitted ? .disconnected : .cleanupFailed,
        target: recoveryVerified ? state.target : nil,
        sessionActive: false,
        ownerPID: nil,
        thuReady: configurationReady,
        previousCleanupVerified: state.cleanupVerified,
        originalCleanupReceipt: state.originalCleanupReceipt,
        recoveryVerified: recoveryVerified,
        recoveryBasis: state.nativeLocalRecoveryVerified == true
          ? "native_owned_objects" : state.recoveryReceipt?.basis,
        recoveryReceipt: state.recoveryReceipt,
        warning: warning ?? system.flatMap(historicalHelperWarning)
      )
    }
  } else {
    if commandLock == nil || !dependencies.mutationLeaseAvailable() {
      report = UserProductStatusReport(
        state: .disconnecting,
        target: nil,
        sessionActive: false,
        ownerPID: nil,
        thuReady: configurationReady,
        previousCleanupVerified: nil,
        originalCleanupReceipt: nil,
        recoveryVerified: false,
        recoveryBasis: nil,
        recoveryReceipt: nil,
        warning: "A foreground session is still cleaning up."
      )
      return try encodeUserProductStatus(report, json: json)
    }
    report = UserProductStatusReport(
      state: .disconnected,
      target: nil,
      sessionActive: false,
      ownerPID: nil,
      thuReady: configurationReady,
      previousCleanupVerified: nil,
      originalCleanupReceipt: nil,
      recoveryVerified: false,
      recoveryBasis: nil,
      recoveryReceipt: nil,
      warning: system.flatMap(historicalHelperWarning)
    )
  }
  return try encodeUserProductStatus(report, json: json)
}

private func encodeUserProductStatus(
  _ report: UserProductStatusReport,
  json: Bool
) throws -> UserProductCommandResult {
  if json {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    return .success(String(decoding: try encoder.encode(report), as: UTF8.self) + "\n")
  }
  var lines = ["PowerVPN: \(report.state.rawValue)"]
  if let target = report.target { lines.append("Target: \(target)") }
  if report.sessionActive { lines.append("Session: active") }
  lines.append("THU: \(report.thuReady ? "ready" : "configuration required")")
  if let warning = report.warning {
    lines.append("Warning: \(warning)")
    lines.append(
      report.state == .cleanupFailed
        ? "Run `powervpn recovery inspect --json` for measured recovery."
        : "Run `powervpn doctor --json` for details."
    )
  }
  return .success(lines.joined(separator: "\n") + "\n")
}

private func runUserProductDoctor(
  arguments: [String],
  dependencies: UserProductCommandDependencies
) throws -> UserProductCommandResult {
  guard arguments == ["doctor"] || arguments == ["doctor", "--json"] else {
    throw UserProductCommandError.invalidArguments("usage: powervpn doctor [--json]")
  }
  let configurationSafe = (try? dependencies.loadConfiguration().productTargetsComplete) == true
  let credentialsSafe = dependencies.credentialFileSafe()
  let native = usesNativeBackend(dependencies)
  let system: PowerVPNStatus? = native ? nil : dependencies.systemStatus()
  let nativeFailure = native ? dependencies.nativeBackendFailure() : nil
  let helperInstalled =
    native
    ? nativeFailure == nil
    : system?.appVersion != nil && system?.appBuild != nil && dependencies.helperArtifactSafe()
  // The vendor log only matters to the vendor helper.
  let logFinding = native ? VendorLogFinding.bounded : dependencies.vendorLogFinding()
  let logSafe = logFinding == .bounded
  let session = try dependencies.stateStore.load()
  let recoveryVerified = session?.recoveryReceipt?.permitsReconnect == true
  // Native leftovers are removed automatically by the next up/run/ssh.
  let sessionCleanupSafe = session.map { !$0.terminal || $0.reconnectPermitted } ?? true
  let blocker: String?
  if !configurationSafe {
    blocker = "target_configuration_incomplete"
  } else if !credentialsSafe {
    blocker = "credential_file_unsafe"
  } else if !helperInstalled {
    blocker =
      native ? (nativeFailure?.rawValue ?? "native_helper_unavailable") : "vendor_helper_missing"
  } else if !logSafe {
    blocker = vendorLogBlocker(logFinding)
  } else if !sessionCleanupSafe {
    blocker = "previous_cleanup_unverified"
  } else {
    blocker = nil
  }
  let nativeInstallStale = native && dependencies.nativeInstallCurrent() == false
  let warning =
    nativeInstallStale
    ? "the installed native backend differs from this powervpn \(powervpnVersion)"
    : system.flatMap(historicalHelperWarning)
  let report = UserProductDoctorReport(
    ready: blocker == nil,
    targetConfigurationSafe: configurationSafe,
    credentialFileSafe: credentialsSafe,
    helperInstalled: helperInstalled,
    vendorLogSafe: native ? nil : logSafe,
    sessionCleanupSafe: sessionCleanupSafe,
    previousCleanupVerified: session?.cleanupVerified,
    originalCleanupReceipt: session?.originalCleanupReceipt,
    recoveryVerified: recoveryVerified,
    recoveryBasis: session?.recoveryReceipt?.basis,
    recoveryReceipt: session?.recoveryReceipt,
    blocker: blocker,
    nextAction: nativeFailure.map(\.next)
      ?? (blocker == "previous_cleanup_unverified"
        ? "powervpn recovery inspect --json"
        : (!logSafe && logFinding.repairable
          ? vendorLogRepairCommand
          : (nativeInstallStale
            ? NativeBundledPayload.sudoCommand("install", invokedAs: dependencies.executablePath)
            : nil))),
    warning: warning
  )
  if arguments.last == "--json" {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    return UserProductCommandResult(
      standardOutput: String(decoding: try encoder.encode(report), as: UTF8.self) + "\n",
      standardError: "",
      exitCode: report.ready ? 0 : 2
    )
  }
  var lines = ["PowerVPN doctor: \(report.ready ? "ready" : "blocked")"]
  if let blocker { lines.append("Blocker: \(blocker)") }
  if let nextAction = report.nextAction { lines.append("Next: \(nextAction)") }
  if let warning { lines.append("Warning: \(warning)") }
  return UserProductCommandResult(
    standardOutput: lines.joined(separator: "\n") + "\n",
    standardError: "",
    exitCode: report.ready ? 0 : 2
  )
}

private func runInternalProductProxy(
  arguments: [String],
  sessionID: String?,
  dependencies: UserProductCommandDependencies
) async throws -> UserProductCommandResult {
  guard arguments.count == 4,
    let port = UInt16(arguments[3]), port > 0
  else { throw UserProductCommandError.invalidArguments("internal command rejected") }
  let target = try resolveUserProductTarget(arguments[1], dependencies: dependencies)
  guard target.host == arguments[2], port == 22 else {
    return .failure("PowerVPN: SSH destination does not match the configured target.", exitCode: 70)
  }
  if let sessionID {
    var abandoned = false
    let found = try dependencies.stateStore.update(sessionID: sessionID) {
      guard $0.proxyStarted == false else { return }
      if $0.phase == .connecting { $0.proxyStarted = true } else { abandoned = true }
    }
    guard found, !abandoned else {
      return .failure("PowerVPN: the ssh command that started this session is gone.", exitCode: 70)
    }
  }
  let proxyArguments = [
    "proxy", "ssh",
    "--resource-display-name", target.resource,
    "--ssh-target", target.key,
    target.host, "22", "--non-interactive",
  ]
  let result: ProxyCommandResult
  if let sessionID {
    result = try await dependencies.sessionProxyRunner(proxyArguments, sessionID)
  } else {
    result = try await dependencies.proxyRunner(proxyArguments)
  }
  let stateBeforeCompletion = sessionID.flatMap { expectedID in
    guard let state = try? dependencies.stateStore.load(), state.sessionID == expectedID else {
      return nil as UserProductSessionState?
    }
    return state
  }
  let readySessionClosedWithCleanup =
    sessionID != nil
    && result.exitCode != 74
    && (stateBeforeCompletion?.phase == .connected
      || stateBeforeCompletion?.phase == .disconnecting)
  let proxyStreamClosedWithCleanup =
    sessionID != nil
    && result.exitCode != 74
    && result.standardError.trimmingCharacters(in: .whitespacesAndNewlines) == "child_failed"
  let normalSessionClose = readySessionClosedWithCleanup || proxyStreamClosedWithCleanup
  let cleanupReceipt = result.cleanupReceipt.map(UserProductOriginalCleanupReceipt.init)
  let cleanupVerified =
    result.nativeCleanup?.cleanupVerified
    ?? cleanupReceipt?.cleanupVerified ?? (result.exitCode != 74)
  let failure =
    result.exitCode == 0 || normalSessionClose
    ? nil : userProductProxyFailure(result.standardError)
  let failureDetail =
    failure == nil ? nil : NativeFailureDetail.parse(token: result.standardError)
  if let sessionID {
    _ = try? dependencies.stateStore.update(sessionID: sessionID) { state in
      state.phase = result.exitCode == 0 || normalSessionClose ? .disconnected : .failed
      state.schemaVersion = 2
      state.cleanupVerified = cleanupVerified
      state.originalCleanupReceipt = cleanupReceipt
      state.nativeCleanup = result.nativeCleanup
      if result.nativeCleanup?.localCleanupVerified == true, !cleanupVerified {
        state.nativeLocalRecoveryVerified = true
      }
      state.failure = failure
      state.failureDetail = failureDetail
    }
  }
  return UserProductCommandResult(
    standardOutput: result.standardOutput,
    standardError: failure.map { userProductFailureMessage($0, detail: failureDetail) + "\n" }
      ?? "",
    exitCode: result.exitCode
  )
}

func resolveUserProductTarget(
  _ key: String,
  dependencies: UserProductCommandDependencies
) throws -> UserProductTarget {
  guard ProductM2SSHTarget(rawValue: key) != nil else {
    throw UserProductCommandError.invalidArguments("invalid target: \(key)")
  }
  let configuration: PowerVPNTargetsConfiguration
  do {
    configuration = try dependencies.loadConfiguration()
  } catch let error as PowerVPNTargetsConfigurationError {
    throw UserProductCommandError.invalidArguments(error.token)
  }
  let configured: PowerVPNTargetConfiguration
  do {
    configured = try configuration.target(named: key)
  } catch let error as PowerVPNTargetsConfigurationError {
    throw UserProductCommandError.invalidArguments(error.token)
  }
  guard let resource = configured.resourceDisplayName else {
    throw UserProductCommandError.invalidArguments(
      "target '\(key)' is missing its resource mapping in targets.json"
    )
  }
  return UserProductTarget(
    key: key,
    host: configured.host,
    user: configured.user,
    resource: resource
  )
}

func effectiveSSHConfiguration(
  target: UserProductTarget,
  dependencies: UserProductCommandDependencies
) -> UserProductSSHEffectiveConfiguration? {
  let result = dependencies.processRunner.run(
    executable: "/usr/bin/ssh",
    arguments: UserProductSSHArguments.configuration(target: target.key),
    io: .captured
  )
  guard result.started, result.exitCode == 0,
    let parsed = UserProductSSHEffectiveConfiguration.parse(result.output),
    parsed.hostname == target.host,
    parsed.user == target.user,
    parsed.port == 22,
    parsed.controlMaster == "auto" || parsed.controlMaster == "yes",
    parsed.controlPath.hasPrefix(
      FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".ssh", isDirectory: true).path + "/"
    )
  else { return nil }
  return parsed
}

func checkMaster(
  _ state: UserProductSessionState,
  dependencies: UserProductCommandDependencies
) -> UserProductProcessResult {
  dependencies.processRunner.run(
    executable: "/usr/bin/ssh",
    arguments: UserProductSSHArguments.checkMaster(
      target: state.target,
      controlPath: state.controlPath
    ),
    io: .captured
  )
}

private func historicalHelperWarning(_ status: PowerVPNStatus) -> String? {
  guard !status.helper.isRunning,
    status.helper.successiveCrashes.map({ $0 > 0 }) == true,
    status.helper.lastTerminatingSignal != nil
  else { return nil }
  return "vendor helper crashed during a previous cleanup; the current session is disconnected."
}

private func protectedUserFileIsSafe(_ path: String) -> Bool {
  var metadata = stat()
  return lstat(path, &metadata) == 0
    && metadata.st_uid == getuid()
    && metadata.st_mode & S_IFMT == S_IFREG
    && metadata.st_mode & 0o777 == 0o600
    && metadata.st_size > 0
}

private func protectedRootExecutableIsSafe(_ path: String) -> Bool {
  var metadata = stat()
  return lstat(path, &metadata) == 0
    && metadata.st_uid == 0
    && metadata.st_mode & S_IFMT == S_IFREG
    && metadata.st_mode & S_IXUSR != 0
    && metadata.st_mode & (S_IWGRP | S_IWOTH) == 0
}

private func userProductProxyFailure(_ raw: String) -> String {
  if let range = raw.range(of: #"native_[a-z_]+"#, options: .regularExpression),
    NativeTunnelFailure(rawValue: String(raw[range])) != nil
  {
    return String(raw[range])
  }
  if raw.contains("integration_info_missing") { return "portal_catalog_incomplete" }
  if raw.contains("preflight_rejected") { return "local_safety_check_failed" }
  if raw.contains("resource_not_found") { return "target_resource_unavailable" }
  if raw.contains("cleanup_unproven") { return "cleanup_unproven" }
  if raw.contains("runtime_unavailable") { return "runtime_unavailable" }
  if raw.contains(proxyTunnelLostToken) { return proxyTunnelLostToken }
  return "connection_failed"
}

private func userProductFailureMessage(
  _ failure: String?, detail: NativeFailureDetail? = nil
) -> String {
  if let native = failure.flatMap(NativeTunnelFailure.init(rawValue:)) {
    let summary = detail?.summary ?? ""
    return "PowerVPN: native backend: " + nativeFailureDescription(native, detail: detail)
      + (summary.isEmpty ? "" : " (\(summary))")
  }
  switch failure {
  case "portal_catalog_incomplete":
    return
      "PowerVPN: THU Portal returned an incomplete resource list after one bounded retry. Try again shortly."
  case "local_safety_check_failed":
    return "PowerVPN: a local safety check blocked the connection. Run `powervpn doctor --json`."
  case "target_resource_unavailable":
    return "PowerVPN: the configured THU resource is not currently available."
  case "cleanup_unproven":
    return
      "PowerVPN: the session ended, but network cleanup could not be verified. Run `powervpn recovery inspect --json`."
  case "runtime_unavailable":
    return "PowerVPN: Portal credentials or target configuration are unavailable."
  case "ssh_master_start_failed":
    return "PowerVPN: the persistent SSH owner could not start."
  case proxyTunnelLostToken:
    return
      "PowerVPN: the tunnel was lost (the native backend restarted or the gateway closed it); the session was closed."
  case "stale_session_cleanup_unverified":
    return
      "PowerVPN: a stale session was quarantined because cleanup is unverified. Run `powervpn recovery inspect --json`."
  case "cleanup_receipt_missing":
    return
      "PowerVPN: cleanup could not be verified because the session receipt is missing. Run `powervpn recovery inspect --json`."
  default:
    return "PowerVPN: connection failed. Run `powervpn doctor --json` for details."
  }
}

/// The action for failure tokens whose message carries no "Run `powervpn …`" hint.
private func userProductFailureNext(_ failure: String?) -> String? {
  if let native = failure.flatMap(NativeTunnelFailure.init(rawValue:)) { return native.next }
  switch failure {
  case "portal_catalog_incomplete":
    return "retry the same command in about 30 seconds"
  case "target_resource_unavailable":
    return "retry later; if it persists, check the target's resource in the THU Portal"
  case "runtime_unavailable", "ssh_master_start_failed":
    return "powervpn doctor --json"
  default:
    return userProductNextAction(in: userProductFailureMessage(failure))
  }
}

private func waitForSessionReceipt(
  sessionID: String,
  dependencies: UserProductCommandDependencies
) async -> UserProductSessionState? {
  for _ in 0..<dependencies.cleanupPollLimit {
    guard let state = try? dependencies.stateStore.load(), state.sessionID == sessionID else {
      return nil
    }
    if state.terminal { return state }
    await dependencies.sleepMilliseconds(500)
  }
  return nil
}

func usesNativeBackend(_ dependencies: UserProductCommandDependencies) -> Bool {
  (try? dependencies.loadConfiguration())?.backend == .native
}

/// Hold the cross-process mutation lease through recovery AND the state commit.
/// Only local objects are recoverable; the original Portal uncertainty survives.
func clearNativeLeftovers(
  _ existing: UserProductSessionState,
  removeState: Bool = false,
  acknowledgePortalLogout: Bool = false,
  dependencies: UserProductCommandDependencies
) async throws -> UserProductCommandResult? {
  guard existing.originatingBackend == .native else { return nativeLeftoversFailure() }
  let mutationLease: any ProductMutationLeaseHolding
  do { mutationLease = try dependencies.acquireMutationLease() } catch {
    return .failure(
      "PowerVPN: native session is busy.", exitCode: 75, next: "retry the same command")
  }
  defer { withExtendedLifetime(mutationLease) {} }
  guard try dependencies.stateStore.load() == existing,
    checkMaster(existing, dependencies: dependencies).exitCode != 0
  else {
    return .failure(
      "PowerVPN: session ownership changed.", exitCode: 75, next: "retry the same command")
  }
  guard let configuration = try? dependencies.loadConfiguration(),
    await dependencies.nativeRecoverStale(configuration)
  else { return nativeLeftoversFailure() }
  guard
    try dependencies.stateStore.compareAndUpdate(
      expected: existing,
      { state in
        state.phase = .failed
        state.cleanupVerified = false
        state.nativeLocalRecoveryVerified = true
        if acknowledgePortalLogout { state.nativePortalLogoutAcknowledged = true }
      }), let recovered = try dependencies.stateStore.load()
  else { return nativeLeftoversFailure() }
  if recovered.nativeCleanup?.portalSessionStillValid == true,
    recovered.nativePortalLogoutAcknowledged != true
  {
    return .failure(
      "PowerVPN: local cleanup succeeded, but the Portal session is still valid after logout.",
      exitCode: 74,
      next:
        "after you end that session in the Portal: powervpn recovery clear --json --acknowledge-portal-logout"
    )
  }
  if removeState {
    guard try dependencies.stateStore.archiveNativeRecoveryAndRemove(expected: recovered) else {
      return nativeLeftoversFailure()
    }
  }
  return nil
}

private func nativeLocalRecoveryResult(_ report: NativeTunnelCleanupReport? = nil)
  -> UserProductCommandResult
{
  let portal = report?.portalCleanupVerified == true ? "verified" : "unverified"
  let detail =
    report.map {
      ($0.portalFailureClass == "transport_failed" ? "transport_failed" : $0.portalStatus) + "; "
    } ?? ""
  return .success(
    "PowerVPN: disconnected\nLocal cleanup: verified (routes, SAs, connections, credentials removed)\nOriginal Portal cleanup: \(portal) (\(detail)receipt retained)\n"
  )
}

private func nativeLeftoversFailure() -> UserProductCommandResult {
  .failure(
    "PowerVPN: the previous native session left a route or SA that could not be removed.",
    exitCode: 69,
    next: "sudo launchctl kickstart -k system/\(NativeHelperPaths.label)"
  )
}

func nativeFailureDescription(
  _ failure: NativeTunnelFailure, detail: NativeFailureDetail? = nil
) -> String {
  switch failure {
  case .helperUnavailable: return "the root helper is not installed or not running."
  case .charonUnavailable: return "charon is not running."
  case .targetInvalid: return "the target is not configured for a Portal resource."
  case .portalRejected: return "Portal login failed."
  case .portalUnavailable:
    return "the Portal transport or resource catalog is temporarily unavailable."
  case .portalConfigurationRejected: return "the Portal configuration or TLS trust was rejected."
  case .cleanupUnproven: return "an earlier native session has unverified cleanup."
  case .resourceUnavailable: return "the Portal resource for this target was not found."
  case .ikeFailed:
    switch detail?.cause {
    case .gatewayRefused?: return "the gateway rejected the IKE negotiation."
    case .timedOut?: return "the gateway did not answer the IKE negotiation."
    default: return "IKE negotiation with the gateway failed."
    }
  case .childFailed:
    switch detail?.cause {
    case .gatewayRefused?: return "the gateway refused to install the tunnel for this resource."
    case .timedOut?: return "the gateway did not answer the tunnel request in time."
    default:
      return "the tunnel (child SA) could not be established; the cause was not identified."
    }
  case .localVirtualIPFailed:
    return
      "charon could not create the tunnel's virtual IP on this Mac (a local fault, not a gateway refusal)."
  case .routeRejected: return "the helper refused to route the target into the tunnel."
  case .busy: return "another session is starting or stopping."
  case .cancelled: return "the session start was cancelled."
  }
}
