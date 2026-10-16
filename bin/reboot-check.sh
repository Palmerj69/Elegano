#!/bin/bash
sleep 30
OUT="$HOME/Elegana/logs/reboot-check.txt"
{ echo "Reboot check: $(date)"; echo "Uptime: $(uptime)"; bash "$HOME/Elegana/app/scripts/macos/check-services.sh"; } > "$OUT" 2>&1
rm -f "$HOME/Library/LaunchAgents/com.elegana.reboot-check.plist"
open -e "$OUT"
launchctl bootout "gui/$(id -u)/com.elegana.reboot-check" 2>/dev/null
