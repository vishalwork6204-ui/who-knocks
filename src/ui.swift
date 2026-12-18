import SwiftUI
import AppKit

final class Model: ObservableObject, @unchecked Sendable {
  @Published var items: [(file: String, alert: Alert)] = []
  @Published var confirming = false
  @Published var busy = false
  @Published var result: (Bool, String)?
  var resized: () -> Void = {}
  func refresh() {
    let known = Set(items.map { $0.file })
    let files = ((try? fm.contentsOfDirectory(atPath: queueDir)) ?? []).filter { $0.hasSuffix(".json") && !known.contains($0) }.sorted()
    var fresh: [(file: String, alert: Alert)] = []
    for f in files {
      if let d = fm.contents(atPath: queueDir + "/" + f), let a = try? JSONDecoder().decode(Alert.self, from: d) { fresh.append((f, a)) }
      else { try? fm.removeItem(atPath: queueDir + "/" + f) }
    }
    if fresh.isEmpty { return }
    // Danger goes first, but never swap the card the user is already reading.
    let head = Array(items.prefix(1)), rest = Array(items.dropFirst()) + fresh
    items = head + rest.filter { $0.alert.level == "red" } + rest.filter { $0.alert.level != "red" }
    NSSound(named: fresh.contains { $0.alert.level == "red" } ? "Sosumi" : "Glass")?.play()
    resized()
  }
  func next() {
    if let f = items.first?.file { try? fm.removeItem(atPath: queueDir + "/" + f); items.removeFirst() }
    confirming = false; result = nil
    if items.isEmpty { refresh() }
    if items.isEmpty { NSApp.terminate(nil) }
    resized()
  }
  func close() { if let a = items.first?.alert, result == nil { log("CLOSED", a.title + " | " + a.key) }; next() }
  func trust() {
    guard let a = items.first?.alert else { return }
    var t: [String: String] = load(trustPath, [:]); t[a.key] = a.rows.first?.value ?? ""; save(trustPath, t)
    log("TRUSTED", a.title + " | " + a.key); next()
  }
  func act() {
    guard let a = items.first?.alert, let x = a.action else { return }
    if needsConfirm(x) && !confirming { confirming = true; resized(); return }
    busy = true; resized()
    DispatchQueue.global().async {
      let r = perform(x); log(r.0 ? "DONE" : "FAILED", "\(x.button): \(a.title) | \(r.1)")
      DispatchQueue.main.async { self.busy = false; self.confirming = false; self.result = r; self.resized() }
    }
  }
}
let amber = Color(red: 0.80, green: 0.50, blue: 0.08), red = Color(red: 0.87, green: 0.24, blue: 0.24), green = Color(red: 0.20, green: 0.60, blue: 0.35)

struct Pill: View {
  let text: String; let color: Color; let go: () -> Void
  var body: some View {
    Button(action: go) { Text(text).font(.system(size: 13, weight: .semibold)).foregroundColor(.white)
      .padding(.horizontal, 15).padding(.vertical, 8).background(color).clipShape(RoundedRectangle(cornerRadius: 8)) }.buttonStyle(.plain)
  }
}
struct Card: View {
  @ObservedObject var m: Model
  var body: some View { if let a = m.items.first?.alert { card(a) } }
  func when(_ d: Date) -> String { let f = DateFormatter(); f.dateFormat = "d MMM, h:mm a"; return f.string(from: d) }
  func card(_ a: Alert) -> some View {
    let tint = a.level == "red" ? red : amber, grey = Color(white: 0.28)
    let boxTint = m.result.map { $0.0 ? green : red } ?? tint
    let head = m.result.map { $0.0 ? "Done" : "Not finished" } ?? (m.busy ? "Working" : m.confirming ? "Are you sure?" : "What to do")
    let text = m.result?.1 ?? (m.busy ? "Please wait. Your Mac may ask for your password." : m.confirming ? confirmText(a.action!) : a.todo)
    return VStack(alignment: .leading, spacing: 0) {
      HStack(spacing: 14) {
        Image(systemName: a.icon).font(.system(size: 25, weight: .semibold)).foregroundColor(.white).frame(width: 52, height: 52).background(tint).clipShape(RoundedRectangle(cornerRadius: 13))
        VStack(alignment: .leading, spacing: 4) {
          Text(a.level == "red" ? "DANGER" : "CHECK THIS").font(.system(size: 12, weight: .bold)).foregroundColor(tint)
          Text(verbatim: a.title).font(.system(size: 19, weight: .semibold)).foregroundColor(.white).fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 0)
        if m.items.count > 1 { Text("1 of \(m.items.count)").font(.system(size: 12)).foregroundColor(.gray) }
      }.padding(22)
      VStack(alignment: .leading, spacing: 14) {
        ForEach(0..<a.rows.count, id: \.self) { i in
          HStack(alignment: .top, spacing: 12) {
            Image(systemName: a.rows[i].icon).font(.system(size: 14)).foregroundColor(.gray).frame(width: 20)
            Text(a.rows[i].label).font(.system(size: 13)).foregroundColor(.gray).frame(width: 84, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
              Text(verbatim: a.rows[i].value).font(.system(size: 14, weight: .medium)).foregroundColor(.white).fixedSize(horizontal: false, vertical: true)
              if !a.rows[i].sub.isEmpty { Text(verbatim: a.rows[i].sub).font(.system(size: 12)).foregroundColor(Color(white: 0.7)).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 0)
          }
        }
      }.padding(.horizontal, 22).padding(.bottom, 18)
      VStack(alignment: .leading, spacing: 5) {
        Text(head).font(.system(size: 12, weight: .bold)).foregroundColor(boxTint)
        Text(verbatim: text).font(.system(size: 14)).foregroundColor(.white).fixedSize(horizontal: false, vertical: true)
      }.padding(14).frame(maxWidth: .infinity, alignment: .leading).background(boxTint.opacity(0.16)).clipShape(RoundedRectangle(cornerRadius: 10)).padding(.horizontal, 22)
      HStack(spacing: 10) {
        Text(when(a.date)).font(.system(size: 12)).foregroundColor(.gray)
        Spacer()
        if m.busy { EmptyView() }
        else if m.result != nil { Pill(text: "Close", color: grey) { m.next() } }
        else if m.confirming {
          Pill(text: "Cancel", color: grey) { m.confirming = false; m.resized() }
          Pill(text: "Yes, " + a.action!.button.lowercased(), color: tint) { m.act() }
        } else {
          Pill(text: "Close", color: grey) { m.close() }
          if !a.trust.isEmpty { Pill(text: a.trust, color: grey) { m.trust() } }
          if let x = a.action { Pill(text: x.button, color: tint) { m.act() } }
        }
      }.padding(22)
    }.frame(width: 580).background(Color(white: 0.13)).clipShape(RoundedRectangle(cornerRadius: 18))
  }
}
final class Panel: NSPanel { override var canBecomeKey: Bool { true } }

@MainActor func showUI() {
  let fd = open(base + "/ui.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
  if fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0 { exit(0) }   // a popup is already open, it picks up new alerts itself
  let app = NSApplication.shared; app.setActivationPolicy(.accessory)
  let m = Model(); m.refresh(); if m.items.isEmpty { exit(0) }
  let host = NSHostingView(rootView: Card(m: m))
  let w = Panel(contentRect: NSRect(x: 0, y: 0, width: 580, height: 400), styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
  w.isOpaque = false; w.backgroundColor = .clear; w.hasShadow = true; w.level = .floating; w.hidesOnDeactivate = false
  w.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]; w.isMovableByWindowBackground = true; w.contentView = host
  var placed = false
  m.resized = { DispatchQueue.main.async {
    let s = host.fittingSize, v = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame ?? .zero
    let top = placed ? w.frame.maxY : v.maxY - 40, x = placed ? w.frame.minX : v.midX - s.width / 2
    w.setFrame(NSRect(x: x, y: top - s.height, width: s.width, height: s.height), display: true); w.invalidateShadow(); placed = true
  } }
  m.resized(); w.orderFrontRegardless()
  Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in m.refresh() }
  app.run()
}
@MainActor func renderAll(_ out: String, _ mode: String) {
  let m = Model(); m.refresh(); let all = m.items; var i = 0
  for it in all {
    m.items = [it]; m.confirming = mode == "confirm" && it.alert.action.map(needsConfirm) == true
    let r = ImageRenderer(content: Card(m: m).padding(20).background(Color(white: 0.45))); r.scale = 1.5
    if let c = r.cgImage { try? NSBitmapImageRep(cgImage: c).representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: "\(out)/card\(i).png")) }
    i += 1
  }
}
