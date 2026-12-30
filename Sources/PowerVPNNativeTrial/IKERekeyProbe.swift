import Darwin
import Foundation
import PowerVPNCore
import PowerVPNPortal
import PowerVPNProduct

/// `--ike-rekey-probe <target>`: one live session through the installed helper
/// with an IKE lifetime of five minutes instead of the Portal's eight hours.
///
/// Expected course, in seconds: IKE SA A is replaced by B at 180 and deleted at
/// 300, the CHILD SA is rekeyed at 330 while only B exists (as in production,
/// where that happens 17 minutes after the handover), B is replaced by C at 360
/// and deleted at 480. One ssh connection prints a line per second throughout.
///
/// A gateway that refuses the short lifetime fails the probe without saying
/// anything about the production lifetime.
private enum IKERekeyProbe {
  static let timers = NativeRekeyProbeTimers(ikeLifetime: 300, childRekey: 330)
  static let durationSeconds = 520.0
  static let firstTickSeconds = 15.0
  static let largestGapSeconds = 10.0
}

private final class ProbeTicks: @unchecked Sendable {
  private let lock = NSLock()
  private let clock = ContinuousClock()
  private let start = ContinuousClock.now
  private var last: ContinuousClock.Instant?
  private var first: Double?
  private var count = 0
  private var gap = 0.0

  private func seconds(since instant: ContinuousClock.Instant) -> Double {
    let parts = instant.duration(to: clock.now).components
    return Double(parts.seconds) + Double(parts.attoseconds) / 1e18
  }

  var elapsed: Double { seconds(since: start) }

  func received(_ data: Data) {
    let lines = data.filter { $0 == 0x0A }.count
    guard lines > 0 else { return }
    lock.withLock {
      if let last { gap = max(gap, seconds(since: last)) }
      if first == nil { first = seconds(since: start) }
      last = clock.now
      count += lines
    }
  }

  /// The time since the last line counts as a gap too.
  var result: (first: Double?, count: Int, gap: Double) {
    lock.withLock { (first, count, max(gap, last.map { seconds(since: $0) } ?? .infinity)) }
  }
}

private func sampleIKEs(target: String) -> [NativeRekeySample.IKE]? {
  guard
    let session = try? VICISession(
      socketPath: NativeHelperPaths.vici, timeoutMilliseconds: 3_000)
  else { return nil }
  defer { session.close() }
  guard let result = try? session.streamedRequest(command: "list-sas", event: "list-sa") else {
    return nil
  }
  return NativeRekeySample.ikes(result.events, target: target)
}

private func routeInterface(_ host: String) async -> String? {
  let result = await BoundedCommandRunner().run(
    BoundedCommandRequest(
      executable: "/sbin/route", arguments: ["-n", "get", host], timeoutMilliseconds: 2_000,
      stdoutLimitBytes: 4_096, stderrLimitBytes: 1_024))
  let output = String(decoding: result.stdout, as: UTF8.self)
  return output.split(whereSeparator: \.isNewline).lazy
    .map { $0.trimmingCharacters(in: .whitespaces) }
    .first { $0.hasPrefix("interface: ") }
    .map { String($0.dropFirst("interface: ".count)) }
}

private func describe(_ sample: NativeRekeySample) -> String {
  let ikes = sample.ikes.map { ike in
    let children = ike.children.map { "child\($0.id):\($0.state)" }.joined(separator: ",")
    return "ike\(ike.id):\(ike.state)[\(children)]"
  }
  return ikes.joined(separator: " ") + " route=" + (sample.interface ?? "unknown")
}

func executeIKERekeyProbe(targetKey: String) async -> Int32 {
  guard let configuration = try? PowerVPNTargetsConfiguration.currentMachine(),
    let target = try? configuration.target(named: targetKey)
  else {
    report("probe_target", false)
    return 64
  }
  // The lease `run`, `up`, `down` and recovery take, held until the cleanup is
  // done: none of them can start or clear a session while the probe has one.
  guard let mutationLease = try? ProductMutationLease.acquireCurrentMachine() else {
    print("another powervpn session is active; run `powervpn down` first")
    return 75
  }
  defer { withExtendedLifetime(mutationLease) {} }
  let status = try? NativeHelperClient.send(.init(op: .status))
  guard status?.capabilities?.contains(NativeHelperResponse.ikeReauthCapability) == true else {
    report("helper_supports_ike_reauth", false)
    return 77
  }
  let tunnel: NativeTunnel
  switch await NativeTunnel.open(
    configuration: configuration, targetKey: targetKey, rekeyProbe: IKERekeyProbe.timers)
  {
  case .success(let opened): tunnel = opened
  case .failure(let failure):
    print("inconclusive: no session with the short lifetime (\(failure.failure.rawValue))")
    guard failure.cleanupVerified else {
      print(
        "cleanup not verified: local=\(failure.cleanupReport?.localCleanupVerified ?? false)"
          + " portal_still_valid=\(failure.cleanupReport?.portalSessionStillValid ?? false);"
          + " do not repeat the probe before checking this")
      return 77
    }
    return 75
  }

  let ticks = ProbeTicks()
  let ssh = Process()
  let output = Pipe()
  ssh.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
  // The alias keeps the identity and host key settings of the user's ssh config.
  ssh.arguments = [
    "-T", "-o", "HostName=" + target.host, "-o", "User=" + target.user,
    "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ProxyCommand=none",
    "-o", "ProxyJump=none", "-o", "ControlMaster=no", "-o", "ControlPath=none",
    "-o", "ClearAllForwardings=yes",
    "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
    targetKey, "while echo tick; do sleep 1; done",
  ]
  ssh.standardInput = FileHandle.nullDevice
  ssh.standardError = FileHandle.nullDevice
  ssh.standardOutput = output
  output.fileHandleForReading.readabilityHandler = { ticks.received($0.availableData) }

  var samples: [NativeRekeySample] = []
  if (try? ssh.run()) != nil {
    var printed = ""
    while ticks.elapsed < IKERekeyProbe.durationSeconds, !Task.isCancelled, ssh.isRunning {
      if let ikes = sampleIKEs(target: targetKey) {
        let sample = NativeRekeySample(ikes: ikes, interface: await routeInterface(target.host))
        samples.append(sample)
        let line = describe(sample)
        if line != printed {
          print("t=\(Int(ticks.elapsed))s \(line)")
          fflush(stdout)
          printed = line
        }
      }
      try? await Task.sleep(for: .milliseconds(500))
    }
  }
  let survived = ssh.isRunning && ticks.elapsed >= IKERekeyProbe.durationSeconds
  let observed = ticks.result
  output.fileHandleForReading.readabilityHandler = nil
  if ssh.isRunning {
    ssh.terminate()
    ssh.waitUntilExit()
  }
  let cleanup = await tunnel.shutdownReport()
  let interface = samples.lazy.compactMap(\.interface).last

  print(
    "ticks=\(observed.count) first_tick_s=\(observed.first.map { String(format: "%.1f", $0) } ?? "none")"
      + " largest_gap_s=\(String(format: "%.1f", observed.gap))"
      + " portal_before_logout=\(cleanup.portalVerification?.before.state.rawValue ?? "unknown")")
  var checks = NativeRekeyEvidence.evaluate(samples).map { ($0.name, $0.passed) }
  checks += [
    ("one_ssh_connection_survived", survived),
    ("first_line_in_time", (observed.first ?? .infinity) <= IKERekeyProbe.firstTickSeconds),
    ("largest_gap_within_limit", observed.gap <= IKERekeyProbe.largestGapSeconds),
    ("local_cleanup_verified", cleanup.localCleanupVerified),
    ("portal_cleanup_verified", cleanup.portalCleanupVerified),
    ("tunnel_interface_removed", interface.map { if_nametoindex($0) == 0 } ?? false),
  ]
  for (name, passed) in checks { report(name, passed) }
  return checks.allSatisfy(\.1) ? 0 : 1
}
