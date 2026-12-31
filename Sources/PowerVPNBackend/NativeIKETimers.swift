/// When charon replaces the IKE SA of a native session.
///
/// strongSwan starts the replacement at `rekey_time` or `reauth_time`, deletes
/// the old IKE SA `over_time` later, and proposes the sum as the lifetime in
/// Main Mode. With `over_time` 0 both happen in the same second, and the session
/// ends when the Portal's IKE lifetime (eight hours on THU) is over.
///
/// IKEv1 has no IKE rekeying, so both timers run a new Main Mode. The overlap
/// uses `reauth_time` because only that job waits while a CHILD SA is being
/// rekeyed.
package struct NativeIKETimers: Equatable, Sendable {
  /// Long enough for one Main Mode with all its retransmissions (about 40 s)
  /// and a few delayed starts.
  package static let overlapSeconds: UInt32 = 120
  /// Below this the overlap would take a large part of the lifetime.
  package static let minimumLifetime: UInt32 = 300

  package let rekey: UInt32
  package let reauth: UInt32
  package let over: UInt32

  /// `overlap` is false for a helper whose charon cannot reauthenticate (it
  /// would create a second utun for the virtual IP) and whose broker accepts
  /// only `over_time` 0.
  package init(lifetime: UInt32, overlap: Bool) {
    if overlap, lifetime >= Self.minimumLifetime {
      rekey = 0
      reauth = lifetime - Self.overlapSeconds
      over = Self.overlapSeconds
    } else {
      rekey = lifetime
      reauth = 0
      over = 0
    }
  }

  /// The two shapes the initializer produces, and nothing else.
  static func permits(rekey: UInt32, reauth: UInt32, over: UInt32) -> Bool {
    if over == 0 { return rekey > 0 && reauth == 0 }
    return over == overlapSeconds && rekey == 0 && reauth >= minimumLifetime - overlapSeconds
      && reauth <= UInt32.max - over
  }
}

/// Short lifetimes for the live rekey probe of `powervpn-native-trial`. The
/// product never sets them.
package struct NativeRekeyProbeTimers: Equatable, Sendable {
  package let ikeLifetime: UInt32
  package let childRekey: UInt32

  package init(ikeLifetime: UInt32, childRekey: UInt32) {
    self.ikeLifetime = ikeLifetime
    self.childRekey = childRekey
  }
}
