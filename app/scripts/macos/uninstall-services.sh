#!/bin/bash
# Stops and removes the Elegana launchd services. Keys, certificates and data are kept.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/common.sh"
launchctl bootout "$DOMAIN/$NODE_LABEL" 2>/dev/null && echo "stopped $NODE_LABEL"
launchctl bootout "$DOMAIN/$CORE_LABEL" 2>/dev/null && echo "stopped $CORE_LABEL"
rm -f "$AGENTS/$NODE_LABEL.plist" "$AGENTS/$CORE_LABEL.plist"
echo "Services removed. Data kept in $BASE. To delete everything as well: rm -rf \"$BASE\""
