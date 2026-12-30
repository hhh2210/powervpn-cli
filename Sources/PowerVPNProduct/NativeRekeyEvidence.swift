import PowerVPNCore

/// What `powervpn-native-trial --ike-rekey-probe` saw of its session at one
/// moment, and what a series of these observations proves.
package struct NativeRekeySample: Equatable, Sendable {
  package struct Child: Equatable, Sendable {
    package var id: Int
    package var state: String
    package var bytesIn: UInt64
    package init(id: Int, state: String, bytesIn: UInt64) {
      self.id = id
      self.state = state
      self.bytesIn = bytesIn
    }
  }
  package struct IKE: Equatable, Sendable {
    package var id: Int
    package var state: String
    package var children: [Child]
    package init(id: Int, state: String, children: [Child]) {
      self.id = id
      self.state = state
      self.children = children
    }
  }

  package var ikes: [IKE]
  /// Where the target's route points; nil when the query itself failed.
  package var interface: String?
  package init(ikes: [IKE], interface: String?) {
    self.ikes = ikes
    self.interface = interface
  }

  /// The IKE SAs of the sessions of `target` in one `list-sas` reply.
  package static func ikes(_ events: [VICIMessage], target: String) -> [IKE] {
    func text(_ fields: [VICIElement], _ wanted: String) -> String {
      for case .keyValue(let key, let value) in fields where key == wanted {
        return String(decoding: value, as: UTF8.self)
      }
      return ""
    }
    return events.flatMap { event in
      event.elements.compactMap { element -> IKE? in
        guard case .section(let name, let fields) = element,
          name.hasPrefix(NativeTunnel.namePrefix + target + "-"),
          let id = Int(text(fields, "uniqueid"))
        else { return nil }
        var children: [Child] = []
        for case .section("child-sas", let entries) in fields {
          for case .section(_, let child) in entries {
            guard let childID = Int(text(child, "uniqueid")) else { continue }
            children.append(
              Child(
                id: childID, state: text(child, "state"),
                bytesIn: UInt64(text(child, "bytes-in")) ?? 0))
          }
        }
        return IKE(id: id, state: text(fields, "state"), children: children)
      }
    }
  }
}

package enum NativeRekeyEvidence {
  package struct Check: Equatable, Sendable {
    package let name: String
    package let passed: Bool
  }

  /// The expected course: IKE SA A is replaced by B, A is deleted, the child is
  /// rekeyed while only B exists, B is replaced by C, B is deleted.
  package static func evaluate(_ samples: [NativeRekeySample]) -> [Check] {
    var order: [Int] = []
    for sample in samples {
      for ike in sample.ikes where ike.state == "ESTABLISHED" && !order.contains(ike.id) {
        order.append(ike.id)
      }
    }
    let second = order.count > 1 ? order[1] : nil
    let firstChild = samples.lazy.compactMap { installed($0).first?.child.id }.first
    let isNew = { (child: Int) in child != firstChild }

    // The first moment another child carries the session.
    let rekeyed = samples.first { sample in installed(sample).contains { isNew($0.child.id) } }
    let newChild = rekeyed.flatMap { installed($0).first { isNew($0.child.id) }?.child.id }
    // Bytes received by that child once only the last IKE SA is left; nil in a
    // sample where that IKE SA does not carry it.
    let received = samples.filter { order.count == 3 && $0.ikes.map(\.id) == [order[2]] }
      .map { sample in installed(sample).first { $0.child.id == newChild }?.child.bytesIn }
    let interfaces = Set(samples.compactMap(\.interface))

    return [
      Check(name: "two_ike_replacements", passed: order.count == 3),
      Check(
        name: "old_ike_sas_removed",
        passed: order.count == 3 && samples.last?.ikes.map(\.id) == [order[2]]),
      Check(
        name: "child_kept_by_first_replacement",
        passed: samples.contains { sample in
          installed(sample).contains { $0.ike == second && $0.child.id == firstChild }
        }),
      Check(
        name: "child_rekeyed_on_replacement_alone",
        passed: second != nil && rekeyed?.ikes.map(\.id) == [second!]),
      Check(
        name: "traffic_returns_on_last_ike",
        passed: newChild != nil && !received.contains(nil)
          && (received.last ?? nil) ?? 0 > (received.first ?? nil) ?? 0),
      Check(name: "route_interface_unchanged", passed: interfaces.count == 1),
    ]
  }

  private static func installed(
    _ sample: NativeRekeySample
  ) -> [(ike: Int, child: NativeRekeySample.Child)] {
    sample.ikes.filter { $0.state == "ESTABLISHED" }.flatMap { ike in
      ike.children.filter { $0.state == "INSTALLED" }.map { (ike.id, $0) }
    }
  }
}
