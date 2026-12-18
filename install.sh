#!/bin/sh
# Builds Who Knocks on this Mac and starts it for the current user. No admin rights needed.
set -e
cd "$(dirname "$0")"
[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user, not with sudo."; exit 1; }
command -v swiftc >/dev/null || { echo "Install Apple's command line tools first: xcode-select --install"; exit 1; }
LABEL=com.local.whoknocks
DEST="$HOME/.local/share/whoknocks"
AGENT="$HOME/Library/LaunchAgents/$LABEL.plist"
mkdir -p "$DEST/src" "$HOME/.local/bin" "$HOME/Library/LaunchAgents"
cp src/*.swift "$DEST/src/"
cp build.sh whoknocks.sh "$DEST/"
"$DEST/build.sh"
[ -x "$DEST/whoknocks" ] || { echo "The build failed."; exit 1; }
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
install -m 755 whoknocks.sh "$HOME/.local/bin/whoknocks.sh"
rm -f "$AGENT"
plutil -create xml1 "$AGENT"
plutil -insert Label -string "$LABEL" "$AGENT"
plutil -insert ProgramArguments -json '["/bin/sh"]' "$AGENT"
plutil -insert ProgramArguments.1 -string "$HOME/.local/bin/whoknocks.sh" "$AGENT"
plutil -insert RunAtLoad -bool true "$AGENT"
plutil -insert StartInterval -integer 60 "$AGENT"
plutil -insert AbandonProcessGroup -bool true "$AGENT"
sleep 1
launchctl bootstrap "gui/$(id -u)" "$AGENT"
echo "Who Knocks is running. The first check only learns what is normal on this Mac."
