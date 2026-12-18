import Foundation
import AppKit

// Every block action is one of the fixed kinds below. Nothing read from a file is ever run as a command.
func admin(_ cmd: [String]) -> Bool {
  let sh = cmd.map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }.joined(separator: " ")
  let esc = sh.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
  return run("/usr/bin/osascript", ["-e", "do shell script \"\(esc)\" with prompt \"Who Knocks needs your password to block this.\" with administrator privileges"], timeout: 180)?.code == 0
}
func alive(_ pid: Int32, _ path: String) -> Bool { kill(pid, 0) == 0 || errno == EPERM ? exePath(pid) == path : false }
func stop(_ pid: Int32, _ path: String) -> Bool {
  guard pid > 1, !path.isEmpty, pid != getpid() else { return false }
  if !alive(pid, path) { return true }
  if kill(pid, SIGTERM) != 0 && errno == EPERM { _ = admin(["/bin/kill", "-TERM", "\(pid)"]) }
  for _ in 0..<30 { if !alive(pid, path) { return true }; usleep(100_000) }
  if kill(pid, SIGKILL) != 0 && errno == EPERM { _ = admin(["/bin/kill", "-KILL", "\(pid)"]) }
  usleep(500_000); return !alive(pid, path)
}
// Anything that changes the Mac is confirmed, and the exact target is shown, whatever the saved alert says.
func needsConfirm(_ a: Action) -> Bool { !["settings", "reveal"].contains(a.kind) }
func confirmText(_ a: Action) -> String { a.warning + (a.path.isEmpty ? "" : "\n\nTarget: " + clean(a.path, 300)) }
func realKind(_ p: String) -> mode_t? { var s = stat(); return lstat(p, &s) == 0 ? s.st_mode & S_IFMT : nil }   // does not follow links
func directChild(_ p: String, of dirs: [String], ending: String) -> Bool {
  let n = p as NSString; return dirs.contains(n.deletingLastPathComponent) && n.lastPathComponent.hasSuffix(ending) && n.standardizingPath == p && !p.contains("//")
}
let rootQuarantine = "/private/var/whoknocks-quarantine"     // only an administrator can change this folder
func quarantine(_ path: String) -> Bool {
  let f = DateFormatter(); f.dateFormat = "yyyyMMdd-HHmmss"
  let name = f.string(from: Date()) + "-" + (path as NSString).lastPathComponent
  var dest = quarantineDir + "/" + name
  if realKind(base) != S_IFDIR || realKind(quarantineDir) != S_IFDIR || (try? fm.moveItem(atPath: path, toPath: dest)) == nil {
    let parent = (path as NSString).deletingLastPathComponent
    // Nothing in the home folder needs administrator rights, so they are only used for system folders.
    guard ["/Library/LaunchDaemons", "/Library/LaunchAgents", "/Applications"].contains(parent) else { return false }
    dest = rootQuarantine + "/" + name
    _ = admin(["/bin/sh", "-c", "cd -P \"$1\" && [ \"$(/bin/pwd -P)\" = \"$1\" ] && [ ! -L \"./$2\" ] && [ ! -L \"$0\" ] && /bin/mkdir -p \"$0\" && /bin/mv -n \"./$2\" \"$0/$3\"", rootQuarantine, parent, (path as NSString).lastPathComponent, name])
  }
  let ok = realKind(path) == nil && realKind(dest) != nil
  if ok { log("BLOCK", "Moved \(path) to \(dest)") }
  return ok
}
func settings(_ pane: String) { if let u = URL(string: "x-apple.systempreferences:" + pane) { NSWorkspace.shared.open(u) } }

// Returns (worked, message for the popup)
func perform(_ a: Action) -> (Bool, String) {
  switch a.kind {
  case "stop":
    guard stop(a.pid, a.path) else { return (false, "It could not be stopped. It is still running.") }
    if a.extra != "firewall" { return (true, "Stopped. It is no longer running. It can return if something starts it again, and you will be warned.") }
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    _ = admin(["/bin/sh", "-c", "\"$0\" --add \"$1\" && \"$0\" --blockapp \"$1\"", fw, a.path])
    let blocked = (run(fw, ["--getappblocked", a.path])?.text ?? "").lowercased().contains("block")
      && !(run(fw, ["--getappblocked", a.path])?.text ?? "").lowercased().contains("permitted")
    return blocked ? (true, "Stopped, and the firewall now refuses incoming connections to it.")
                   : (false, "Stopped, but the firewall rule was not added. If it starts again, other devices can still reach it.")
  case "startup":
    let dirs = ["/Library/LaunchDaemons", "/Library/LaunchAgents", home + "/Library/LaunchAgents"]
    guard directChild(a.path, of: dirs, ending: ".plist"), realKind(a.path) == S_IFREG else { return (false, "Not blocked: unexpected file location.") }
    guard (a.path as NSString).lastPathComponent != "com.local.whoknocks.plist" else { return (false, "Not blocked: this is Who Knocks itself.") }
    guard fileHash(a.path) == a.hash else { return (false, "Not blocked: the file changed after this warning. A new warning will follow.") }
    let label = plist(a.path)?["Label"] as? String ?? "", sys = a.path.hasPrefix("/Library/LaunchDaemons/")
    let target = (sys ? "system/" : "gui/\(getuid())/") + label
    // The file can claim any label, so only stop a loaded job that really came from this file.
    func job() -> String? { label.isEmpty ? nil : run("/bin/launchctl", ["print", target]).flatMap { o in o.code == 0 && lines(o.text).contains { $0.trimmingCharacters(in: .whitespaces) == "path = " + a.path } ? o.text : nil } }
    let before = job(), pid = before.flatMap { match($0, "\\n\\s*pid = (\\d+)") }.flatMap { Int32($0[1]) }, exe = pid.map(exePath) ?? ""
    if before != nil { if sys { _ = admin(["/bin/launchctl", "bootout", target]) } else { _ = run("/bin/launchctl", ["bootout", target]) } }
    guard quarantine(a.path) else { return (false, "It could not be removed.") }
    if let p = pid, !exe.isEmpty { for _ in 0..<30 where alive(p, exe) { usleep(100_000) } }
    if job() != nil || (pid != nil && !exe.isEmpty && alive(pid!, exe)) { return (false, "Removed from automatic start, but it is still running. Restart the Mac to stop it.") }
    return before != nil ? (true, "Stopped, and removed from automatic start. The file is kept safely and can be put back.")
      : (true, "Removed from automatic start. It was not loaded from this file. If you think a copy is running, restart the Mac.")
  case "app":
    guard directChild(a.path, of: ["/Applications", home + "/Applications"], ending: ".app"), realKind(a.path) == S_IFDIR else { return (false, "Not blocked: unexpected app location.") }
    for l in lines(run("/bin/ps", ["-axo", "pid="])?.text ?? "") {
      if let pid = Int32(l.trimmingCharacters(in: .whitespaces)) { let p = exePath(pid); if p.hasPrefix(a.path + "/") { _ = stop(pid, p) } }
    }
    return quarantine(a.path) ? (true, "Closed and moved out of Applications. It is kept safely and can be put back.") : (false, "The app could not be moved.")
  case "sharing":
    guard ["com.openssh.sshd", "com.apple.screensharing", "com.apple.smbd"].contains(a.path) else { return (false, "Not blocked: unknown service.") }
    _ = admin(["/bin/sh", "-c", "/bin/launchctl disable \"system/$0\"; /bin/launchctl bootout \"system/$0\"; case \"$0\" in com.openssh.sshd) /usr/bin/pkill -x sshd; /usr/bin/pkill -x sshd-session;; com.apple.screensharing) /usr/bin/pkill -x screensharingd;; esac; true", a.path])
    return run("/bin/launchctl", ["print", "system/" + a.path])?.code != 0 ? (true, "Turned off. Anyone connected through it has been disconnected.")
      : (false, "It is still on. Turn it off in System Settings, General, Sharing.")
  case "firewall":
    _ = admin(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"])
    return (run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"])?.text ?? "").contains("enabled") ? (true, "The firewall is on again.") : (false, "The firewall is still off.")
  case "settings":
    guard match(a.path, "^com\\.apple\\.[A-Za-z.-]+$") != nil else { return (false, "Unknown settings page.") }
    settings(a.path); return (true, "System Settings is open. Make the change there.")
  case "reveal": NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: a.path)]); return (true, "The file is shown in Finder.")
  default: return (false, "Unknown action.")
  }
}
