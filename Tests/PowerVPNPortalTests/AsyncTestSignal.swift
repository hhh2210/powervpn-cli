import Foundation

/// One-shot flag an async test can await without parking a cooperative
/// thread. Waiting on a DispatchSemaphore from an async test holds the very
/// thread the awaited task needs; on small CI runners that turns into
/// timeouts or a hung test run.
final class AsyncTestSignal: @unchecked Sendable {
  private let lock = NSLock()
  private var raised = false

  func signal() { lock.withLock { raised = true } }

  func wait(timeout: Duration = .seconds(2)) async -> Bool {
    let deadline = ContinuousClock.now + timeout
    while !lock.withLock({ raised }) {
      guard ContinuousClock.now < deadline else { return false }
      try? await Task.sleep(for: .milliseconds(5))
    }
    return true
  }
}

/// Waits until `condition` holds. Bounded by time, not by a count of yields: ten
/// thousand yields can be over in 40 ms, and a loaded runner may need longer to
/// start the awaited task. The caller records the failure when this returns false.
func waitUntil(
  timeout: Duration = .seconds(5), _ condition: () async -> Bool
) async -> Bool {
  let deadline = ContinuousClock.now + timeout
  while ContinuousClock.now < deadline {
    if await condition() { return true }
    try? await Task.sleep(for: .milliseconds(1))
  }
  return await condition()
}
