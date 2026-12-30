import Testing

@testable import PowerVPNProduct

@Suite struct NativeRekeyEvidenceTests {
  private typealias Sample = NativeRekeySample

  private func ike(_ id: Int, _ state: String = "ESTABLISHED", _ children: [Sample.Child] = [])
    -> Sample.IKE
  {
    .init(id: id, state: state, children: children)
  }

  private func child(_ id: Int, _ bytes: UInt64 = 1, _ state: String = "INSTALLED") -> Sample.Child
  {
    .init(id: id, state: state, bytesIn: bytes)
  }

  private func expectedCourse() -> [Sample] {
    [
      [ike(1, "ESTABLISHED", [child(1)])],
      [ike(1, "REKEYING"), ike(2, "CONNECTING", [child(1)])],
      [ike(1, "REKEYING"), ike(2, "ESTABLISHED", [child(1)])],
      [ike(2, "ESTABLISHED", [child(1)])],
      [ike(2, "ESTABLISHED", [child(1, 1, "REKEYED"), child(2, 10)])],
      [ike(2, "REKEYING"), ike(3, "ESTABLISHED", [child(2, 20)])],
      [ike(3, "ESTABLISHED", [child(2, 30)])],
      [ike(3, "ESTABLISHED", [child(2, 40)])],
    ].map { Sample(ikes: $0, interface: "utun5") }
  }

  private func failed(_ samples: [Sample]) -> [String] {
    NativeRekeyEvidence.evaluate(samples).filter { !$0.passed }.map(\.name)
  }

  @Test func acceptsTheExpectedCourseAndOneFailedRouteQuery() {
    var samples = expectedCourse()
    samples[3].interface = nil
    #expect(failed(samples) == [])
  }

  @Test func refusesASessionThatWasNeverReplaced() {
    let samples = Array(repeating: expectedCourse()[0], count: 4)
    #expect(
      failed(samples) == [
        "two_ike_replacements", "old_ike_sas_removed", "child_kept_by_first_replacement",
        "child_rekeyed_on_replacement_alone", "traffic_returns_on_last_ike",
      ])
    #expect(failed([]).count == 6)
  }

  @Test func namesTheStepThatWentWrong() {
    var leaked = expectedCourse()
    leaked[7].ikes.append(ike(2, "REKEYING"))
    // Traffic could still come through the leftover, so it proves nothing.
    #expect(failed(leaked) == ["old_ike_sas_removed", "traffic_returns_on_last_ike"])

    var early = expectedCourse()
    early[4].ikes.insert(ike(1, "REKEYING"), at: 0)
    #expect(failed(early) == ["child_rekeyed_on_replacement_alone"])

    var silent = expectedCourse()
    silent[7].ikes[0].children[0].bytesIn = 30
    #expect(failed(silent) == ["traffic_returns_on_last_ike"])

    // The gateway drops the child although the last IKE SA stays.
    var dropped = expectedCourse()
    dropped[7].ikes[0].children = []
    #expect(failed(dropped) == ["traffic_returns_on_last_ike"])

    var moved = expectedCourse()
    moved[5].interface = "utun6"
    #expect(failed(moved) == ["route_interface_unchanged"])
  }
}
