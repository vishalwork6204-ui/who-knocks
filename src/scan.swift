import Foundation
import CryptoKit

typealias Items = [String: String]        // thing -> fingerprint
var old: [String: Items] = [:], now: [String: Items] = [:], first = false
var broken: [String] = []
var trusted: [String: String] = [:], seen: [String: Int] = [:]

// Returns what is new or changed since the last scan. The first time a check runs it only learns.
// A check that could not run passes nil and keeps its last known state, so it cannot raise false alarms.
func changes(_ check: String, _ cur: Items?) -> [String] {
  guard let cur = cur else { now[check] = old[check]; broken.append(check); return [] }
  now[check] = cur
  guard let was = old[check] else { return [] }
  return cur.filter { was[$0.key] != $0.value }.map { $0.key }.sorted()
}
func raise(_ a: Alert) {
  if trusted[a.key] != nil { log("TRUSTED-SEEN", a.title + " | " + a.key); return }
  var a = a; let n = (seen[a.key] ?? 0) + 1; seen[a.key] = n
  a.rows.append(Row(icon: "clock", label: "Seen before", value: n == 1 ? "No, this is the first time" : "Yes, warned \(n - 1) time\(n == 2 ? "" : "s") before", sub: ""))
  a.rows = a.rows.map { Row(icon: $0.icon, label: $0.label, value: clean($0.value), sub: clean($0.sub)) }; a.title = clean(a.title)
  log(a.level == "red" ? "HIGH" : "MEDIUM", a.title + " | " + a.rows.map { "\($0.label): \($0.value)" }.joined(separator: "; "))
  let file = sha(Data(a.key.utf8)).prefix(16) + ".json"      // same alert waiting already = replaced, not repeated
  save(queueDir + "/" + file, a)
}
func fileHash(_ p: String) -> String {
  if let h = hashFile(p, 64 << 20) { return h }
  // Not readable as a normal file. The change time and file number cannot simply be set back like the edit time can.
  var s = stat(); guard stat(p, &s) == 0 else { return realKind(p) == nil ? "missing" : "broken link" }
  return "meta|\(s.st_mode)|\(s.st_size)|\(s.st_mtimespec.tv_sec).\(s.st_mtimespec.tv_nsec)|\(s.st_ctimespec.tv_sec).\(s.st_ctimespec.tv_nsec)|\(s.st_dev)|\(s.st_ino)"
}
func list(_ d: String) -> [String] { ((try? fm.contentsOfDirectory(atPath: d)) ?? []).filter { $0 != ".DS_Store" }.sorted() }
func why(_ t: String, _ s: String = "") -> Row { Row(icon: "questionmark.circle", label: "Likely why", value: t, sub: s) }
func what(_ t: String, _ s: String = "") -> Row { Row(icon: "eye", label: "What", value: t, sub: s) }
func stopAction(_ p: Prog) -> Action? {
  if p.path.isEmpty || p.maker.apple && !isGeneric(p.path) || p.name == "launchd" || (p.path as NSString).lastPathComponent == "launchd" { return nil }
  return Action(kind: "stop", button: "Block", warning: "This closes \(p.name). Anything unsaved in it may be lost." + (isGeneric(p.path) ? "" : " The firewall will also refuse connections to it, which needs your password."),
                pid: p.pid, path: p.path, extra: isGeneric(p.path) ? "" : "firewall")
}

// ---- 1 and 2: open ports and live connections ----
struct Sock { var local, lport, remote: String; var state: String; var name: String; var pid: Int32 }
func sockets() -> [Sock]? {
  // whoknocks.sh passes the list in. macOS gives this program an empty list if it asks for it directly.
  let text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
  guard text.contains("Local Address") else { return nil }
  // A program name can contain a line break, so pieces are joined back onto their row first.
  var joined: [String] = [], unread: Items = [:]
  for l in lines(text) { if match(l, "^(tcp|Active |Proto )") == nil && !joined.isEmpty { joined[joined.count - 1] += " " + l } else { joined.append(l) } }
  let found: [Sock] = joined.compactMap { l in
    guard let m = match(l, "^tcp\\S*\\s+\\d+\\s+\\d+\\s+(\\S+)\\.(\\d+|\\*)\\s+(\\S+)\\.(\\d+|\\*)\\s+(LISTEN|ESTABLISHED)\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+(.*):(\\d+)\\s+[0-9a-f]{5}\\s+[0-9a-f]{8}\\s+[0-9a-f]{16}\\s+[0-9a-f]{8}\\s+[0-9a-f]{8}\\s+\\d+\\s+\\d+\\s+[0-9a-f]+\\s*$") else {
      if match(l, "^tcp.*\\s(LISTEN|ESTABLISHED)\\s") != nil { let f = l.split(separator: " "); unread[clean(f.count > 5 ? "\(f[3]) to \(f[4]), \(f[5])" : "unknown address", 140)] = clean(l, 150) }
      return nil
    }
    return Sock(local: m[1], lport: m[2], remote: m[3], state: m[5], name: m[6], pid: Int32(m[7]) ?? 0)
  }
  // Everything readable is still checked. A row that cannot be read may be hiding something, so it gets its own warning.
  if old["unread"] == nil { old["unread"] = [:] }      // reported even on the very first scan
  for k in changes("unread", unread.mapValues { _ in "row" }) {
    raise(Alert(level: "red", icon: "eye.slash.fill", title: "A program may be hiding its network activity", rows: [Row(icon: "app.badge", label: "Who", value: "Could not be identified", sub: unread[k]!),
      what("Using \(k)", "Its entry in the network list is unreadable"), why("A program with an unusual or disguised name", "Best guess, not proof")],
      todo: "Open Activity Monitor and look for a program you do not know. Restart the Mac if unsure.", key: "unread:" + k, trust: "", action: nil))
  }
  return found
}
// A program chooses its own name, so check the name in the list belongs to that process number.
func sameProcess(_ s: Sock) -> Bool {
  var b = [CChar](repeating: 0, count: 256); proc_name(s.pid, &b, 256)
  let real = [String(cString: b), (exePath(s.pid) as NSString).lastPathComponent, (ps(s.pid, "ucomm"))].filter { !$0.isEmpty }
  return real.isEmpty || real.contains { $0.hasPrefix(s.name) || s.name.hasPrefix($0) }
}
func loopback(_ a: String) -> Bool { a.hasPrefix("127.") || a == "::1" || a.hasPrefix("fe80::1%lo0") }
let remotePorts = ["22": "Remote Login (SSH)", "5900": "Screen Sharing", "3283": "Apple Remote Desktop", "5938": "TeamViewer", "7070": "AnyDesk", "445": "File Sharing", "548": "File Sharing", "9100": "a monitoring service"]
let shareService = ["22": "com.openssh.sshd", "5900": "com.apple.screensharing", "445": "com.apple.smbd"]
func device(_ ip: String) -> (String, String) {
  if match(ip, "^[0-9.]+$|:") == nil { return ("Computer named \(clean(ip, 60))", "The name is given by that computer and is not proof") }
  let name = lines(run("/usr/bin/dscacheutil", ["-q", "host", "-a", "ip_address", ip], timeout: 4)?.text ?? "").first { $0.hasPrefix("name: ") }.map { String($0.dropFirst(6)) }
  let near = match(ip, "^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|169\\.254\\.|fe80:|f[cd])") != nil
  return (name.map { "\(clean($0, 60)) (\(ip))" } ?? "Computer at \(ip)", near ? "On the same network as you" + (name == nil ? ". Device name: unknown" : "") : "From the internet, outside your network")
}
func checkNetwork() {
  guard let s = sockets() else { _ = changes("ports", nil); _ = changes("inbound", nil); _ = changes("unread", nil); return }
  var ports: Items = [:], progs: [String: (Prog, Set<String>)] = [:], cache: [Int32: Prog] = [:]
  func who(_ x: Sock) -> Prog { if let p = cache[x.pid] { return p }; 
    if !sameProcess(x) { return Prog(pid: 0, path: "", name: clean(x.name, 60), task: "", folder: "Its name does not match its process", user: "unknown", parent: "", maker: Maker(name: "unknown maker", apple: false, signed: false, team: "", ident: "")) }
    let p = prog(x.pid, x.name); cache[x.pid] = p; return p }
  let open = s.filter { $0.state == "LISTEN" && !loopback($0.local) }
  for x in open {
    let p = who(x); if p.path.isEmpty && kill(x.pid, 0) != 0 && errno == ESRCH { continue }
    progs[p.key, default: (p, [])].1.insert(x.lport)
  }
  for (k, v) in progs { ports[k] = "open"; _ = v }
  let live = s.filter { x in x.state == "ESTABLISHED" && !loopback(x.remote) && x.remote != x.local && (remotePorts[x.lport] != nil || open.contains { $0.lport == x.lport }) }
  for k in changes("ports", ports) {
    let (p, set) = progs[k]!, list = set.sorted().joined(separator: ", ")
    if p.maker.apple && !isGeneric(p.path) { log("INFO", "Apple program \(p.name) opened port \(list), no popup"); continue }
    let users = Set(live.filter { set.contains($0.lport) }.map { $0.remote })
    raise(Alert(level: "amber", icon: "network", title: "\(p.name) can now be reached from your network", rows: [p.whoRow, p.startedRow,
      what("Opened port \(list)", "Other devices on your network can try to connect to it"),
      why(isGeneric(p.path) ? "A development server or script was started" : p.maker.signed ? "The app offers sharing, calling or a local service" : "Unknown reason", "Best guess, not proof"),
      Row(icon: "person.2", label: "Connected", value: users.isEmpty ? "Nobody is connected to it now" : users.sorted().joined(separator: ", "), sub: "")],
      todo: p.maker.signed || isGeneric(p.path) ? "If you just started this, choose \(p.trustable ? "Trust" : "Close"). If not, choose Block." : "The maker is unknown. Choose Block unless you are sure what this is.",
      key: "port:" + k, trust: p.trustable ? "Trust" : "", action: stopAction(p)))
  }
  var inb: Items = [:], byKey: [String: Sock] = [:]
  for x in live { let k = "\(x.remote)|\(remotePorts[x.lport] ?? who(x).key)"; inb[k] = "on"; byKey[k] = x }
  for k in changes("inbound", inb) {
    let x = byKey[k]!, d = device(x.remote), p = who(x), service = remotePorts[x.lport]
    if service == nil && p.maker.apple && !isGeneric(p.path) { log("INFO", "\(d.0) connected to Apple program \(p.name), no popup"); continue }
    let users = lines(run("/usr/bin/who", [])?.text ?? "").filter { $0.contains("(" + x.remote) }.compactMap { $0.split(separator: " ").first.map(String.init) }
    var act = stopAction(p)
    if let sv = shareService[x.lport] { act = Action(kind: "sharing", button: "Disconnect", warning: "This turns off \(service!) on this Mac and disconnects everyone using it. It needs your password.", path: sv) }
    raise(Alert(level: service == nil ? "amber" : "red", icon: service == nil ? "laptopcomputer.and.arrow.down" : "exclamationmark.shield.fill",
      title: service == nil ? "Another device connected to \(p.name)" : "Someone is connected to your Mac right now", rows: [
      Row(icon: "laptopcomputer", label: "Who", value: d.0, sub: d.1),
      what(service ?? "\(p.name), port \(x.lport)", service == nil ? "They can use whatever this program offers" : "They may be able to see files or control this Mac"),
      Row(icon: "key", label: "Account", value: users.isEmpty ? "Not shown by macOS" : Set(users).joined(separator: ", "), sub: ""),
      why(service == nil ? "Someone opened your test server or shared service" : "Remote access is turned on", service == nil ? "Best guess, not proof" : "Normal only if you asked someone for remote help")],
      todo: service == nil ? "If you did not expect this device, choose Block." : "If you do not know who this is, disconnect now, then change your Mac password.",
      key: "in:" + k, trust: service != nil || p.trustable ? "I know them" : "", action: act))
  }
}
func checkLogins() {
  guard let o = run("/usr/bin/last", ["-200"]) else { _ = changes("logins", nil); return }
  var c: Items = [:]
  for l in lines(o.text) {
    // A local login has the weekday where a remote one has the other computer's address or name.
    let f = l.split(separator: " ").map(String.init)
    if f.count > 6, f[1] != "time", match(f[2], "^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$") == nil, match(f[3], "^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$") != nil { c[f[0...6].joined(separator: " ")] = "login" }
  }
  // Older logins dropping out of the list is normal, so keep what was already known.
  let merged = old["logins"].map { $0.merging(c) { a, _ in a } } ?? c
  for k in changes("logins", merged) {
    let f = k.split(separator: " ").map(String.init), d = device(f[2])
    raise(Alert(level: "red", icon: "person.badge.key.fill", title: "Someone logged in to this Mac remotely", rows: [
      Row(icon: "laptopcomputer", label: "Who", value: d.0, sub: d.1), Row(icon: "key", label: "Account", value: f[0], sub: ""),
      what("Remote login at \(f[3...6].joined(separator: " "))", "They could run commands and read files"), why("Remote Login is turned on", "Normal only if you logged in from another computer")],
      todo: "If this was not you, turn off Remote Login and change your Mac password.", key: "login:" + k, trust: "",
      action: Action(kind: "sharing", button: "Turn off", warning: "This turns off Remote Login and disconnects anyone using it. It needs your password.", path: "com.openssh.sshd")))
  }
}
// ---- 3: remote control software, and programs running from risky places ----
func checkProcesses() {
  guard let o = run("/bin/ps", ["-axo", "pid=,comm="]), o.code == 0 else { _ = changes("tools", nil); _ = changes("risky", nil); return }
  // Optional list of temporary folders to skip, one path per line, for developers who build there.
  let ignored = lines((try? String(contentsOfFile: base + "/ignore.txt", encoding: .utf8)) ?? "").filter { $0.hasPrefix("/tmp/") && $0.count > 6 }
  var tools: Items = [:], risky: Items = [:], pid: [String: Int32] = [:]
  for l in lines(o.text) {
    guard let m = match(l, "^\\s*(\\d+)\\s+(.+)$"), let n = Int32(m[1]) else { continue }
    let b = (m[2] as NSString).lastPathComponent
    if match(b, "^(screensharingd|ARDAgent|sshd.*|TeamViewer.*|AnyDesk.*|RustDesk.*|remoting_host|ScreenConnect.*|Splashtop.*|LogMeIn.*|node_exporter|ngrok|cloudflared|vncserver|x11vnc|Hubstaff.*|Teramind.*|ActivTrak.*|TimeDoctor.*|DeskTime.*)$") != nil { tools[b] = "on"; pid[b] = n }
    let p = m[2].hasPrefix("/private/tmp/") ? String(m[2].dropFirst(8)) : m[2]
    if p.hasPrefix(home + "/Downloads/") || p.hasPrefix("/Volumes/") || p.hasPrefix("/Users/Shared/") || (p.hasPrefix("/tmp/") && !ignored.contains { p.hasPrefix($0) }) { risky[m[2]] = "on"; pid[m[2]] = n }
  }
  for k in changes("tools", tools) {
    let p = prog(pid[k]!, k)
    raise(Alert(level: "red", icon: "display.trianglebadge.exclamationmark", title: "Remote access or monitoring software is running", rows: [p.whoRow, p.startedRow,
      what("\(k) started", "Software like this can let others see, control or track this Mac"), why("You or your IT team started it", "Best guess, not proof")],
      todo: "If you did not start this, choose Block.", key: "tool:" + p.key, trust: p.trustable ? "I started it" : "", action: stopAction(p)))
  }
  for k in changes("risky", risky) {
    let p = prog(pid[k]!, k); if p.maker.signed { log("INFO", "Signed program running from \(k)"); continue }
    raise(Alert(level: "amber", icon: "questionmark.app.fill", title: "An unverified program is running", rows: [p.whoRow, p.startedRow,
      what("Running from a download or temporary folder", "Harmful software often runs from here"), why("You opened a downloaded file", "Best guess, not proof")],
      todo: "If you did not open this yourself, choose Block.", key: "risky:" + p.key, trust: p.trustable ? "Trust" : "", action: stopAction(p)))
  }
}
// ---- 4: programs set to start by themselves, and new apps ----
func appID(_ k: String, _ m: Maker) -> String? {
  if m.signed { return m.team + "|" + m.ident }
  // Unsigned apps are identified by everything inside them, not just the main program.
  guard realKind(k) == S_IFDIR, let e = fm.enumerator(atPath: k) else { return nil }
  var h = SHA256(), n = 0, size = 0
  for case let f as String in e {
    let p = k + "/" + f; n += 1; var part = f + "\0"
    switch realKind(p) {
    case S_IFDIR: part += "dir"
    case S_IFLNK: part += "link:" + ((try? fm.destinationOfSymbolicLink(atPath: p)) ?? "?")
    case S_IFREG: size += (try? fm.attributesOfItem(atPath: p))?[.size] as? Int ?? 0
      guard size <= 1 << 30, let x = hashFile(p, 1 << 30) else { return nil }; part += x
    default: return nil
    }
    if n > 50_000 { return nil }
    h.update(data: Data((part + "\n").utf8))
  }
  return h.finalize().map { String(format: "%02x", $0) }.joined()
}
func checkStartup() {
  var c: Items = [:]
  for d in ["/Library/LaunchDaemons", "/Library/LaunchAgents", home + "/Library/LaunchAgents"] { for f in list(d) { c[d + "/" + f] = fileHash(d + "/" + f) } }
  // What each item really runs, kept apart so an edit is only ignored when that has not changed.
  var runs: Items = [:]
  for k in c.keys { let x = plist(k), a = x?["ProgramArguments"] as? [String] ?? [], e = (x?["Program"] as? String) ?? a.first ?? "", m = maker(e)
    let env = (x?["EnvironmentVariables"] as? [String: Any] ?? [:]).map { "\($0.key)=\($0.value)" }.sorted()
    runs[k] = sha(Data(([e, m.team, m.ident, "\(m.signed)"] + a + ["env"] + env).joined(separator: "\0").utf8)) }
  let ranBefore = old["startupruns"] ?? [:]; now["startupruns"] = runs
  for k in changes("startup", c) {
    if plist(k) == nil && c[k] != "missing" {
      raise(Alert(level: "red", icon: "power", title: "A startup file cannot be checked", rows: [Row(icon: "app.badge", label: "Who", value: (k as NSString).lastPathComponent, sub: "What it runs could not be read"),
        what("Added or changed in a startup folder", k), why("A damaged file, or one made to be hard to read", "Best guess, not proof")],
        todo: "If you do not know this file, choose Block.", key: "startup:\(k)|\(c[k]!)", trust: "",
        action: Action(kind: "startup", button: "Block", warning: "This removes the file from automatic start. It is kept and can be put back.", path: k, hash: c[k]!)))
      continue
    }
    let x = plist(k), args = x?["ProgramArguments"] as? [String] ?? [], exe = (x?["Program"] as? String) ?? args.first ?? ""
    let m = maker(exe), edited = old["startup"]?[k] != nil, script = isGeneric(exe) ? args.dropFirst().first { !$0.hasPrefix("-") } ?? "" : ""
    if edited && m.signed && !isGeneric(exe) && ranBefore[k] == runs[k] { log("INFO", "Startup item updated by \(m.name): \(k)"); continue }
    raise(Alert(level: "amber", icon: "power", title: edited ? "An automatic program was changed" : "A program was set to start by itself", rows: [
      Row(icon: "app.badge", label: "Who", value: !script.isEmpty ? "\((script as NSString).lastPathComponent), run by \(appName(exe))" : "\(exe.isEmpty ? (k as NSString).lastPathComponent : appName(exe)), " + (m.signed ? "made by \(m.name)" : "unknown maker"), sub: script.isEmpty ? m.note : "A script, so its maker cannot be confirmed. \(script)"),
      what(edited ? "Its startup file was changed" : "It will now run in the background automatically", k),
      Row(icon: "person", label: "Runs as", value: k.hasPrefix("/Library/LaunchDaemons") ? "The system, with full control" : "Your account", sub: ""),
      why(m.signed && !isGeneric(exe) ? "An app was installed or updated" : "An install script or developer tool added it", "Best guess, not proof")],
      todo: "If you did not just install this, choose Block.", key: "startup:\(k)|\(c[k]!)", trust: "Trust",
      action: Action(kind: "startup", button: "Block", warning: "This stops the program and removes it from automatic start. The file is kept and can be put back.", path: k, extra: (k as NSString).lastPathComponent.replacingOccurrences(of: ".plist", with: ""), hash: c[k]!)))
  }
  var apps: Items = [:]
  for d in ["/Applications", home + "/Applications"] { for f in list(d) where f.hasSuffix(".app") { apps[d + "/" + f] = "app" } }
  for k in changes("apps", apps) {
    let ok = run("/usr/sbin/spctl", ["-a", "-t", "exec", k], timeout: 60)?.code == 0, m = maker(k)
    if ok { log("INFO", "New app \(k), made by \(m.name), approved by macOS"); continue }
    let id = appID(k, m)
    raise(Alert(level: "amber", icon: "square.and.arrow.down.fill", title: "A new app is not approved by Apple", rows: [
      Row(icon: "app.badge", label: "Who", value: "\(appName(k)), " + (m.signed ? "made by \(m.name)" : "unknown maker"), sub: m.note),
      what("Added to Applications", "It did not pass the macOS safety check"), why("You or an installer added it", "Best guess, not proof")],
      todo: "If you do not know this app, choose Block.", key: "app:\(k)|\(id ?? "unidentified")", trust: id == nil ? "" : "Trust",
      action: Action(kind: "app", button: "Block", warning: "This closes the app and moves it out of Applications. It is kept and can be put back.", path: k)))
  }
}
// ---- 5: accounts and device management ----
func checkAccounts() {
  let ad = run("/usr/bin/dscl", [".", "-read", "/Groups/admin", "GroupMembership"]).flatMap { $0.code == 0 ? Dictionary($0.text.split(whereSeparator: { $0 == " " || $0 == "\n" }).dropFirst().map { (String($0), "admin") }, uniquingKeysWith: { a, _ in a }) : nil }
  let us = run("/usr/bin/dscl", [".", "-list", "/Users", "UniqueID"]).flatMap { o -> Items? in
    if o.code != 0 { return nil }; var c: Items = [:]
    for l in lines(o.text) { let f = l.split(separator: " "); if f.count == 2, let n = Int(f[1]), n >= 500 { c[String(f[0])] = "user" } }; return c }
  let set = Action(kind: "settings", button: "Open Settings", warning: "", path: "com.apple.Users-Groups-Settings.extension")
  for k in changes("admins", ad) { raise(Alert(level: "red", icon: "person.fill.badge.plus", title: "An account was given full control of this Mac", rows: [
    Row(icon: "person", label: "Who", value: k, sub: ""), what("Became an administrator", "It can install anything and read all files"), why("Someone with your password changed it", "Best guess, not proof")],
    todo: "If you did not do this, remove the rights in Users & Groups and change your password.", key: "admin:" + k, trust: "", action: set)) }
  for k in changes("users", us) { raise(Alert(level: "red", icon: "person.fill.badge.plus", title: "A new account was created on this Mac", rows: [
    Row(icon: "person", label: "Who", value: k, sub: ""), what("New user account", "Someone can now log in with it"), why("Someone with your password created it", "Best guess, not proof")],
    todo: "If you did not create it, delete it in Users & Groups and change your password.", key: "user:" + k, trust: "", action: set)) }
  let pr = run("/usr/bin/profiles", ["list"]).flatMap { o -> Items? in o.code != 0 ? nil : Dictionary(lines(o.text).compactMap { match($0, "profileIdentifier: (.+)$").map { ($0[1], "on") } }, uniquingKeysWith: { a, _ in a }) }
  for k in changes("profiles", pr) { raise(Alert(level: "red", icon: "building.2.fill", title: "A management profile was installed", rows: [
    Row(icon: "building.2", label: "Who", value: k, sub: ""), what("A profile that can control settings", "It can change, limit or monitor this Mac"), why("A company or an app asked to manage this Mac", "Best guess, not proof")],
    todo: "If you did not approve this, remove it in Device Management.", key: "profile:" + k, trust: "I approved it",
    action: Action(kind: "settings", button: "Open Settings", warning: "", path: "com.apple.Profiles-Settings.extension"))) }
}
// ---- 6: are the Mac's own protections still on ----
func checkProtection() {
  func st(_ e: String, _ a: [String], _ good: String, _ bad: String) -> String? { guard let t = run(e, a)?.text.lowercased() else { return nil }; return t.contains(bad) ? "off" : t.contains(good) ? "on" : nil }
  var c: Items = old["protection"] ?? [:]
  func put(_ k: String, _ v: String?) { if let v = v { c[k] = v } }
  put("firewall", st("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], "enabled", "disabled"))
  put("filevault", st("/usr/bin/fdesetup", ["status"], "filevault is on", "filevault is off"))
  put("gatekeeper", st("/usr/sbin/spctl", ["--status"], "assessments enabled", "disabled"))
  put("sip", st("/usr/bin/csrutil", ["status"], "status: enabled", "status: disabled"))
  let sec = "com.apple.settings.PrivacySecurity.extension"
  let info: [(String, String, String, Action?)] = [
    ("firewall", "The firewall was turned off", "Other devices can reach programs on this Mac more easily", Action(kind: "firewall", button: "Turn on", warning: "This turns the firewall back on. It needs your password.")),
    ("filevault", "Disk encryption was turned off", "If the Mac is lost, its files could be read", Action(kind: "settings", button: "Open Settings", warning: "", path: sec)),
    ("gatekeeper", "App safety checks were turned off", "Unsafe apps can now open without a warning", Action(kind: "settings", button: "Open Settings", warning: "", path: sec)),
    ("sip", "System protection was turned off", "Harmful software could change macOS itself", nil)]
  // Being off is reported even on the very first scan.
  for (k, t, r, a) in info where c[k] == "off" && old["protection"]?[k] != "off" {
    raise(Alert(level: "red", icon: "shield.slash.fill", title: t, rows: [Row(icon: "person", label: "Who", value: "Not recorded by macOS", sub: "Usually someone using your password"), what(t, r), why("Someone or an installer changed it", "Best guess, not proof")],
      todo: a == nil ? "Restart in Recovery mode and run: csrutil enable" : "Turn it on again unless you switched it off on purpose.", key: "protection:" + k, trust: "", action: a))
  }
  now["protection"] = c
  var sh: Items = [:]
  for (s, _) in [("com.openssh.sshd", 0), ("com.apple.screensharing", 0), ("com.apple.smbd", 0)] { if run("/bin/launchctl", ["print", "system/" + s])?.code == 0 { sh[s] = "on" } }
  let names = ["com.openssh.sshd": "Remote Login", "com.apple.screensharing": "Screen Sharing", "com.apple.smbd": "File Sharing"]
  for k in sh.keys.sorted() where old["sharing"]?[k] == nil { let n = names[k]!
    raise(Alert(level: "red", icon: "rectangle.connected.to.line.below", title: "\(n) was turned on", rows: [Row(icon: "person", label: "Who", value: "Not recorded by macOS", sub: "Usually someone using your password"),
      what("\(n) is now on", "Other computers can try to log in to this Mac"), why("Someone turned it on in Settings", "Best guess, not proof")],
      todo: "If you turned this on, choose Close. If not, turn it off now.", key: "sharing:" + k, trust: "", action: Action(kind: "sharing", button: "Turn off", warning: "This turns off \(n) and disconnects anyone using it. It needs your password.", path: k))) }
  now["sharing"] = sh
}
// ---- 7: sensitive settings files, scheduled jobs, proxy ----
func checkFiles() {
  let red = [home + "/.ssh/authorized_keys", "/etc/sudoers", "/etc/hosts"], amber = [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bash_profile", ".bashrc", ".profile", ".ssh/config"].map { home + "/" + $0 }
  let dirs = ["/etc/sudoers.d", "/etc/pam.d"].flatMap { d in list(d).map { d + "/" + $0 } }
  var c: Items = [:]; for f in red + amber + dirs { c[f] = fileHash(f) }
  for k in changes("files", c) where c[k] != "missing" {
    let top = !amber.contains(k), t = k.hasSuffix("authorized_keys") ? ("Someone was given a key to log in", "Whoever holds the key can log in without your password") : k == "/etc/hosts" ? ("Website addresses were redirected", "Real website names can be sent to a fake site")
      : top ? ("Password or admin rules were changed", "This can let programs gain full control") : ("Your Terminal startup file was changed", "Commands in it run every time Terminal opens")
    let a = try? fm.attributesOfItem(atPath: k)
    raise(Alert(level: top ? "red" : "amber", icon: "doc.badge.gearshape.fill", title: t.0, rows: [Row(icon: "person", label: "File owner", value: (a?[.ownerAccountName] as? String) ?? "unknown", sub: "macOS does not record which program changed it"),
      what(k, t.1), why(top ? "An installer, a macOS update or a person changed it" : "A developer tool added its settings", "Best guess, not proof")],
      todo: "If you did not expect this, open the file and check the latest change.", key: "file:\(k)|\(c[k]!)", trust: "", action: Action(kind: "reveal", button: "Show file", warning: "", path: k)))
  }
  if let o = run("/usr/bin/crontab", ["-l"]) {
    let jobs = o.code == 0 ? Dictionary(lines(o.text).filter { !$0.hasPrefix("#") && !$0.isEmpty }.map { (sha(Data($0.utf8)), "job") }, uniquingKeysWith: { a, _ in a }) : [:]
    for k in changes("cron", jobs) { raise(Alert(level: "amber", icon: "calendar.badge.clock", title: "A scheduled job was added", rows: [Row(icon: "person", label: "Who", value: "Your account", sub: "macOS does not record which program added it"), what("A command will run on a timer", "See it in Terminal with: crontab -l"), why("A developer tool or script added it", "Best guess, not proof")],
      todo: "If you did not add this, remove it in Terminal with: crontab -e", key: "cron:" + k, trust: "", action: nil)) }
  } else { _ = changes("cron", nil) }
  if let o = run("/usr/sbin/scutil", ["--proxy"]) {
    var c: Items = [:]; for l in lines(o.text) { if let m = match(l, "^  (HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable) : 1") { let key = m[1].replacingOccurrences(of: "Enable", with: "")
      c[key] = lines(o.text).first { $0.contains(key + "Proxy :") || $0.contains(key + "URLString :") }?.components(separatedBy: " : ").last ?? "on" } }
    for k in changes("proxy", c) { raise(Alert(level: "red", icon: "arrow.triangle.branch", title: "Your internet traffic is being rerouted", rows: [Row(icon: "server.rack", label: "Goes through", value: c[k]!, sub: ""), what("A network proxy was turned on", "Whoever runs it can see which sites you visit"), why("A VPN, company network or debugging tool", "Best guess, not proof")],
      todo: "If you did not set this up, turn it off in Network settings.", key: "proxy:\(k)|\(c[k]!)", trust: "I set it up", action: Action(kind: "settings", button: "Open Settings", warning: "", path: "com.apple.Network-Settings.extension"))) }
  } else { _ = changes("proxy", nil) }
}
// ---- 8: browser extensions ----
func checkBrowsers() {
  var c: Items = [:], info: [String: (String, String, Bool, String)] = [:]
  let sup = home + "/Library/Application Support/"
  for (b, d) in [("Chrome", "Google/Chrome"), ("Edge", "Microsoft Edge"), ("Brave", "BraveSoftware/Brave-Browser")] {
    for p in list(sup + d) where p == "Default" || p.hasPrefix("Profile ") { for e in list("\(sup)\(d)/\(p)/Extensions") where e.count == 32 { let k = "\(b)|\(p)|\(e)"; c[k] = "ext"; info[k] = (b, e, false, "\(sup)\(d)/\(p)/Extensions/\(e)") } }
  }
  for p in list(sup + "Firefox/Profiles") {
    let f = sup + "Firefox/Profiles/\(p)/extensions.json"
    guard let d = contents(f, 64 << 20), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let a = j["addons"] as? [[String: Any]] else { continue }
    for x in a where x["location"] as? String == "app-profile" { let id = x["id"] as? String ?? "?", k = "Firefox|\(p)|\(id)"; c[k] = "ext"
      let o = (x["userPermissions"] as? [String: Any])?["origins"] as? [String] ?? []
      info[k] = ("Firefox", (x["defaultLocale"] as? [String: Any])?["name"] as? String ?? id, o.contains { $0 == "<all_urls>" || $0.hasPrefix("*://*/") }, f) }
  }
  // macOS may refuse background access to browser folders. Blocked is not the same as empty.
  let roots = ["Google/Chrome/Default/Extensions", "Microsoft Edge/Default/Extensions", "BraveSoftware/Brave-Browser/Default/Extensions", "Firefox/Profiles"].map { sup + $0 }
  if roots.contains(where: { do { _ = try fm.contentsOfDirectory(atPath: $0); return false } catch { return (error as NSError).code == NSFileReadNoPermissionError } }) {
    if old["extensions"] != nil || old["nobrowser"] == nil { log("CHECK-FAILED", "Browser extensions are not watched: macOS does not allow background access to browser folders") }
    now["nobrowser"] = ["blocked": "yes"]; return
  }
  for k in changes("extensions", c) {
    var (b, n, all, path) = info[k]!
    if b != "Firefox", let v = list(path).last, let d = contents("\(path)/\(v)/manifest.json"), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
      n = j["name"] as? String ?? n
      if let m = match(n, "^__MSG_(.+)__$"), let l = j["default_locale"] as? String, let d2 = contents("\(path)/\(v)/_locales/\(l)/messages.json"), let j2 = try? JSONSerialization.jsonObject(with: d2) as? [String: [String: Any]] { n = j2.first { $0.key.lowercased() == m[1].lowercased() }?.value["message"] as? String ?? n }
      let hosts = (j["host_permissions"] as? [String] ?? []) + (j["permissions"] as? [Any] ?? []).compactMap { $0 as? String } + (j["content_scripts"] as? [[String: Any]] ?? []).flatMap { $0["matches"] as? [String] ?? [] }
      all = hosts.contains { $0 == "<all_urls>" || match($0, "^(\\*|https?)://\\*/") != nil }
    }
    raise(Alert(level: "amber", icon: "puzzlepiece.extension.fill", title: "A new browser extension was added to \(b)", rows: [Row(icon: "puzzlepiece.extension", label: "Who", value: n, sub: "The name is chosen by its maker and is not proof"),
      what(all ? "It can read every website you open" : "It has limited website access", all ? "This includes pages where you are logged in" : ""), why("You installed it, or your browser synced it", "Best guess, not proof")],
      todo: "If you did not add it, remove it from the Extensions page in \(b).", key: "ext:" + k, trust: "Trust", action: Action(kind: "reveal", button: "Show file", warning: "", path: path)))
  }
}
func scan() {
  let lock = open(base + "/scan.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
  if lock < 0 || flock(lock, LOCK_EX | LOCK_NB) != 0 { return }
  if fm.fileExists(atPath: baselinePath) && (load(baselinePath, [:]) as [String: Items]).isEmpty { log("HIGH", "Saved state was unreadable, learning again") }
  old = load(baselinePath, [:]); trusted = load(trustPath, [:]); seen = load(seenPath, [:])
  checkNetwork(); checkLogins(); checkProcesses(); checkStartup(); checkAccounts(); checkProtection(); checkFiles(); checkBrowsers()
  // A check that stops working is itself reported, once, so the guard never goes blind quietly.
  let bad: Items = Dictionary(broken.map { ($0, "failed") }, uniquingKeysWith: { a, _ in a })
  for k in bad.keys.sorted() where old["broken"]?[k] == nil { log("CHECK-FAILED", "The \(k) check could not run") }
  if let was = old["broken2"], !bad.isEmpty, was == bad, old["told"] != bad {
    raise(Alert(level: "amber", icon: "eye.slash.fill", title: "Who Knocks cannot see everything", rows: [what("These checks are not working: " + bad.keys.sorted().joined(separator: ", "), "Changes there will not be noticed"), why("A macOS update or permission change", "Best guess, not proof")],
      todo: "Run the installer again. If this stays, check the log.", key: "broken:" + bad.keys.sorted().joined(separator: ","), trust: "", action: nil))
    now["told"] = bad
  } else { now["told"] = bad.isEmpty ? [:] : old["told"] }
  now["broken"] = bad; now["broken2"] = old["broken"] ?? [:]
  save(seenPath, seen); save(baselinePath, now)
  if list(queueDir).contains(where: { $0.hasSuffix(".json") }) && ProcessInfo.processInfo.environment["WHOKNOCKS_NOUI"] == nil {
    let p = Process(); p.executableURL = URL(fileURLWithPath: CommandLine.arguments[0]); p.arguments = ["ui"]; try? p.run()
  }
}
