import Foundation
import CryptoKit
import Darwin

// Where things live. WHOKNOCKS_HOME points the whole tool at a test folder.
let home = NSHomeDirectory()
let testHome = ProcessInfo.processInfo.environment["WHOKNOCKS_HOME"]
let base = testHome ?? home + "/Library/Application Support/whoknocks"
let logPath = testHome.map { $0 + "/whoknocks.log" } ?? home + "/Library/Logs/whoknocks.log"
let queueDir = base + "/queue", quarantineDir = base + "/quarantine"
let baselinePath = base + "/baseline.json", trustPath = base + "/trusted.json", seenPath = base + "/seen.json"
let fm = FileManager.default

struct Row: Codable { var icon, label, value, sub: String }
struct Action: Codable { var kind: String; var button: String; var warning: String; var pid: Int32 = 0; var path = ""; var extra = ""; var hash = "" }
struct Alert: Codable {
  var level: String            // red or amber
  var icon, title: String
  var rows: [Row]
  var todo: String
  var key: String              // identity, used for trust and "seen before"
  var trust: String            // button text, empty when trusting makes no sense
  var action: Action?
  var date = Date()
}

func prepare() {
  for d in [base, queueDir, quarantineDir] {
    try? fm.createDirectory(atPath: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  }
}
func clean(_ s: String, _ n: Int = 160) -> String {
  let t = String(String.UnicodeScalarView(s.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : $0 }))
  return t.count > n ? String(t.prefix(n)) + "..." : t
}
func load<T: Decodable>(_ p: String, _ d: T) -> T {
  guard let x = fm.contents(atPath: p), let v = try? JSONDecoder().decode(T.self, from: x) else { return d }
  return v
}
func save<T: Encodable>(_ p: String, _ v: T) {
  let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]
  if let d = try? e.encode(v) { try? d.write(to: URL(fileURLWithPath: p), options: .atomic); chmod(p, 0o600) }
}
func log(_ level: String, _ text: String) {
  let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd HH:mm:ss"
  let line = "\(f.string(from: Date())) [\(level)] \(clean(text, 600))\n"
  if !fm.fileExists(atPath: logPath) { fm.createFile(atPath: logPath, contents: nil, attributes: [.posixPermissions: 0o600]) }
  if let h = FileHandle(forWritingAtPath: logPath) { h.seekToEndOfFile(); h.write(line.data(using: .utf8)!); h.closeFile() }
}

struct Out { var code: Int32; var text: String }
// Runs a command directly (never through a shell). Returns nil when it cannot run or takes too long.
func run(_ exe: String, _ args: [String], timeout: Double = 15) -> Out? {
  let p = Process(), pipe = Pipe()
  p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
  p.standardOutput = pipe; p.standardError = pipe; p.standardInput = FileHandle.nullDevice
  do { try p.run() } catch { return nil }
  var late = false
  let w = DispatchWorkItem { late = true; p.terminate() }
  DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: w)
  let d = pipe.fileHandleForReading.readDataToEndOfFile()
  p.waitUntilExit(); w.cancel()
  return late ? nil : Out(code: p.terminationStatus, text: String(decoding: d, as: UTF8.self))
}
func lines(_ s: String) -> [String] { s.split(separator: "\n").map(String.init) }
func sha(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
// Reads ordinary files only. Pipes, devices and oversized files are refused, so a planted one cannot hang the scan.
func readFile(_ p: String, _ cap: Int, _ each: (Data) -> Void) -> Bool {
  let fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC); if fd < 0 { return false }
  defer { close(fd) }
  var st = stat(); guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size <= cap else { return false }
  var b = [UInt8](repeating: 0, count: 1 << 20), total = 0
  while true {
    let n = read(fd, &b, b.count); if n == 0 { return true }
    total += n; if n < 0 || total > cap { return false }
    each(Data(b[0..<n]))
  }
}
func contents(_ p: String, _ cap: Int = 8 << 20) -> Data? { var d = Data(); return readFile(p, cap) { d.append($0) } ? d : nil }
func hashFile(_ p: String, _ cap: Int) -> String? {
  var h = SHA256(); return readFile(p, cap) { h.update(data: $0) } ? h.finalize().map { String(format: "%02x", $0) }.joined() : nil
}
func plist(_ p: String) -> [String: Any]? { contents(p).flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] } }
func match(_ s: String, _ re: String) -> [String]? {
  guard let r = try? NSRegularExpression(pattern: re, options: [.caseInsensitive]),
        let m = r.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return nil }
  return (0..<m.numberOfRanges).map { i in Range(m.range(at: i), in: s).map { String(s[$0]) } ?? "" }
}

// ---- who is this program ----
struct Maker { var name: String; var apple: Bool; var signed: Bool; var team: String; var ident: String
  var note: String { apple ? "Signature checked: genuine Apple software" : signed ? "Signature checked: valid" : "No valid signature, so the maker cannot be confirmed" } }
var makers: [String: Maker] = [:]
func maker(_ path: String) -> Maker {
  if let m = makers[path] { return m }
  var m = Maker(name: "unknown maker", apple: false, signed: false, team: "", ident: "")
  if let i = run("/usr/bin/codesign", ["-dv", "--verbose=2", path]), i.code == 0 {
    for l in lines(i.text) {
      if l.hasPrefix("Identifier=") { m.ident = String(l.dropFirst(11)) }
      if l.hasPrefix("TeamIdentifier="), !l.hasSuffix("not set") { m.team = String(l.dropFirst(15)) }
      if m.name == "unknown maker", let a = match(l, "^Authority=[^:]+: (.+?)( \\([A-Z0-9]+\\))?$") { m.name = clean(a[1], 60) }
    }
    if run("/usr/bin/codesign", ["--verify", "-R=anchor apple", path], timeout: 25)?.code == 0 { m.apple = true; m.signed = true; m.name = "Apple" }
    else if run("/usr/bin/codesign", ["--verify", "-R=anchor apple generic", path], timeout: 25)?.code == 0 {
      m.signed = true; if m.name == "unknown maker" { m.name = "an App Store developer" }
    } else { m.name = "unknown maker"; m.team = "" }
  }
  makers[path] = m; return m
}
func exePath(_ pid: Int32) -> String {
  var b = [CChar](repeating: 0, count: 4096)
  return proc_pidpath(pid, &b, 4096) > 0 ? String(cString: b) : ""
}
func ps(_ pid: Int32, _ f: String) -> String { (run("/bin/ps", ["-o", f + "=", "-p", "\(pid)"])?.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
func appName(_ path: String) -> String {
  if let c = path.components(separatedBy: "/").first(where: { $0.hasSuffix(".app") }) { return String(c.dropLast(4)) }
  return (path as NSString).lastPathComponent
}
// Tools that can run or carry anything, so Apple's signature on them proves nothing.
let generic = "^(python[0-9.]*|node|ruby|perl[0-9.]*|php[0-9.]*|java|bun|deno|tclsh[0-9.]*|sh|bash|zsh|dash|ksh|osascript|nc|ncat|socat|ssh|sshd.*|httpd|launchd|smbd|screensharingd|ARDAgent|swift.*)$"
func isGeneric(_ path: String) -> Bool { match((path as NSString).lastPathComponent, generic) != nil }

// The real argument list of a process. Text from ps is ambiguous because arguments can contain spaces.
func arguments(_ pid: Int32) -> [String]? {
  var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
  guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
  var b = [UInt8](repeating: 0, count: size)
  guard sysctl(&mib, 3, &b, &size, nil, 0) == 0, size > 4 else { return nil }
  let argc = b.withUnsafeBytes { Int($0.loadUnaligned(as: Int32.self)) }
  var i = 4
  while i < size && b[i] != 0 { i += 1 }        // program path
  while i < size && b[i] == 0 { i += 1 }        // padding
  var out: [String] = []
  while out.count < argc && i < size { let s = i; while i < size && b[i] != 0 { i += 1 }; out.append(String(decoding: b[s..<i], as: UTF8.self)); i += 1 }
  return out.count == argc ? out : nil
}
// Works out which code an interpreter is running. id always changes when the command changes, so it is noticed.
// sure says whether the exact code is known. Only then can it be trusted.
func script(_ path: String, _ argv: [String], _ folder: String) -> (task: String, id: String, sure: Bool) {
  let tool = (path as NSString).lastPathComponent, whole = sha(Data(argv.joined(separator: "\0").utf8))
  if match(tool, "^(nc|ncat|socat|ssh|sshd.*|httpd|launchd|smbd|screensharingd|ARDAgent)$") != nil { return ("", whole, true) }
  // Only plain options are understood. With any other option, other code may be loaded, so the program cannot be trusted.
  let python = tool.lowercased().hasPrefix("python"), shell = match(tool, "^(sh|bash|zsh|dash|ksh)$") != nil
  let plain: Set<String> = python ? ["-u", "-B", "-s", "-E", "-I", "-O", "-OO"] : shell ? ["-e", "-u", "-x"] : []
  let takesValue: Set<String> = python ? ["-W"] : []
  var i = 1, known = true
  while i < argv.count {
    let a = argv[i]
    if python && match(a, "^-[A-Za-z]*m$") != nil { return (i + 1 < argv.count ? "module " + argv[i + 1] : "", whole, false) }
    if (python || shell) && match(a, "^-[A-Za-z]*c$") != nil { return ("inline code", whole, false) }
    if !python && !shell && ["-e", "-E", "--eval", "--print"].contains(a) { return ("inline code", whole, false) }
    if !a.hasPrefix("-") && !a.hasPrefix("+") { break }
    if takesValue.contains(a) { i += 2; continue }
    if python && a == "-X" { known = false; i += 2; continue }
    if !plain.contains(a) { known = false }
    i += 1
  }
  guard i < argv.count else { return ("", whole, false) }
  let file = argv[i].hasPrefix("/") ? argv[i] : folder + "/" + argv[i]
  let h = hashFile(file, 64 << 20)
  return (argv[i], whole + "|" + (h ?? "unreadable"), known && h != nil)
}

struct Prog { var pid: Int32; var path, name, task, folder, user, parent: String; var maker: Maker; var codeID: String? = nil; var sure = false
  var trustable: Bool { !path.isEmpty && (!isGeneric(path) || sure) }
  var key: String {
    if path.isEmpty { return "unknown:\(name)|\(folder)" }     // never let unidentified programs share one identity
    if isGeneric(path) { return "cmd:\(path)|\(codeID ?? "unidentified " + task)|\(folder)" }
    if maker.signed { return "app:\(maker.team)|\(maker.ident)" }
    let h = hashFile(path, 2 << 30) ?? "unreadable"
    return "file:\(path)|\(h)"
  }
  var whoRow: Row { isGeneric(path) ? Row(icon: "app.badge", label: "Who", value: task.isEmpty ? name : "\(clean(task, 60)), run by \(name)", sub: "A script or tool. Its maker cannot be confirmed") : Row(icon: "app.badge", label: "Who", value: "\(name), " + (maker.name == "unknown maker" ? "unknown maker" : "made by \(maker.name)"), sub: maker.note) }
  var startedRow: Row { Row(icon: "person", label: "Started by", value: (user == NSUserName() ? "Your account, " : "Account: ") + user + (parent.isEmpty ? "" : ", from \(parent)"), sub: clean(folder.isEmpty ? path : folder, 110)) }
}
func prog(_ pid: Int32, _ fallback: String) -> Prog {
  let path = exePath(pid)
  var task = "", folder = "", parent = "", code: String?, sure = false
  if !path.isEmpty && isGeneric(path) {
    // Only the script or module name is shown. Other arguments can hold passwords.
    if let o = run("/usr/sbin/lsof", ["-a", "-p", "\(pid)", "-d", "cwd", "-Fn"]) { folder = lines(o.text).first { $0.hasPrefix("n/") }.map { String($0.dropFirst()) } ?? "" }
    if let a = arguments(pid) { let r = script(path, a, folder); (task, code, sure) = (r.task, r.id, r.sure); task = clean(task, 80) }
  }
  var up = Int32(ps(pid, "ppid")) ?? 0, hops = 0
  while up > 1 && hops < 12 {
    let q = exePath(up); if q.contains(".app/") { parent = appName(q); break }
    up = Int32(ps(up, "ppid")) ?? 0; hops += 1
  }
  let name = path.isEmpty ? clean(fallback, 60) : appName(path)
  if parent == name { parent = "" }
  return Prog(pid: pid, path: path, name: name, task: task, folder: folder, user: ps(pid, "user"), parent: parent,
              maker: path.isEmpty ? Maker(name: "unknown maker", apple: false, signed: false, team: "", ident: "") : maker(path), codeID: code, sure: sure)
}
