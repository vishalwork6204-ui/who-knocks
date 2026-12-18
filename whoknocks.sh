#!/bin/sh
# Who Knocks: runs every minute, compares this Mac with its last known state and warns about anything new.
# The checks, popups and blocking are in ~/.local/share/whoknocks (source in src/, rebuild with build.sh).
# History: ~/Library/Logs/whoknocks.log
G="$HOME/.local/share/whoknocks/whoknocks"
if [ ! -x "$G" ]; then
  echo "$(date '+%F %T') [HIGH] The Who Knocks program is missing" >> "$HOME/Library/Logs/whoknocks.log"
  osascript -e 'display alert "Who Knocks is not working" message "Its program file is missing, so this Mac is not being watched. Run the installer again to repair it." as critical giving up after 50' >/dev/null 2>&1
  exit 1
fi
/usr/sbin/netstat -anvW -p tcp 2>/dev/null | "$G" scan
