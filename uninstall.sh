#!/bin/sh
# Stops and removes Who Knocks. Keeps its history and blocked files unless --purge is given.
LABEL=com.local.whoknocks
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null
pkill -x whoknocks 2>/dev/null
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist" "$HOME/.local/bin/whoknocks.sh" "$HOME/.local/share/whoknocks/whoknocks"
if [ "$1" = "--purge" ]; then
  Q="$HOME/Library/Application Support/whoknocks/quarantine"
  if [ -n "$(ls -A "$Q" 2>/dev/null)" ]; then echo "Blocked files are still in: $Q. Move or delete them, then run this again."; exit 1; fi
  rm -rf "$HOME/Library/Application Support/whoknocks" "$HOME/Library/Logs/whoknocks.log"
fi
echo "Who Knocks is removed."
