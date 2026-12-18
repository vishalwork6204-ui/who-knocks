import Foundation
prepare()
let args = CommandLine.arguments
switch args.count > 1 ? args[1] : "scan" {
case "scan": scan()
case "ui": MainActor.assumeIsolated { showUI() }
case "render" where args.count > 2: MainActor.assumeIsolated { renderAll(args[2], args.count > 3 ? args[3] : "") }
case "act" where args.count > 2 && testHome != nil:      // test area only
  let a: Alert? = load(args[2], nil); if let x = a?.action { print(perform(x)) }
default: print("usage: whoknocks scan | ui")
}
