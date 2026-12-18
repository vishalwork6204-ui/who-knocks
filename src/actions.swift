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
func quarantine(_ path: String) -> Bool {
  let f = DateFormatter(); f.dateFormat = "yyyyMMdd-HHmmss"
  let dest = quarantineDir + "/" + f.string(from: Date()) + "-" + (path as NSString).lastPathComponent
  if (try? fm.moveItem(atPath: path, toPath: dest)) == nil { _ = admin(["/bin/mv", "-n", path, dest]) }
  let ok = !fm.fileExists(atPath: path) && fm.fileExists(atPath: dest)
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
    let allowed = ["/Library/LaunchDaemons/", "/Library/LaunchAgents/", home + "/Library/LaunchAgents/"]
    guard allowed.contains(where: { a.path.hasPrefix($0) }), !a.path.contains("/../") else { return (false, "Not blocked: unexpected file location.") }
    let label = (NSDictionary(contentsOfFile: a.path)?["Label"] as? String) ?? a.extra
    let sys = a.path.hasPrefix("/Library/LaunchDaemons/"), target = (sys ? "system/" : "gui/\(getuid())/") + label
    if sys { _ = admin(["/bin/launchctl", "bootout", target]) } else { _ = run("/bin/launchctl", ["bootout", target]) }
    let moved = quarantine(a.path), running = run("/bin/launchctl", ["print", target])?.code == 0
    if moved && !running { return (true, "Stopped, and removed from automatic start. The file is kept safely and can be put back.") }
    return (false, moved ? "Removed from automatic start, but it is still running until you restart the Mac." : "It could not be removed.")
  case "app":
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
  case "settings": settings(a.path); return (true, "System Settings is open. Make the change there.")
  case "reveal": NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: a.path)]); return (true, "The file is shown in Finder.")
  default: return (false, "Unknown action.")
  }
}
