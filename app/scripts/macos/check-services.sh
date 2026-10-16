#!/bin/bash
# Checks the installed services and tests crash recovery: kills each one hard and
# confirms launchd restarts it and the node reconnects.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/common.sh"
FAIL=0
pass() { echo "   PASS  $*"; }
fail() { echo "   FAIL  $*"; FAIL=1; }

say "Services"
for L in "$CORE_LABEL" "$NODE_LABEL"; do
  P="$(service_pid "$L")"
  if [ -n "$P" ]; then pass "$L running (pid $P)"; else fail "$L not running"; fi
done
core_ready() { elegana core status --dir "$CORE_DIR" >/dev/null 2>&1; }
T0=$(date +%s)
if wait_until 60 core_ready; then
  pass "Seeker Core answering ($(( $(date +%s) - T0 ))s)"
  if wait_until 60 node_connected; then
    pass "$NODE connected to Seeker Core over mutual TLS 1.3 ($(( $(date +%s) - T0 ))s)"
  else fail "$NODE not connected after 60s, while Core is answering (see the node log)"; fi
else
  fail "Seeker Core running but not answering after 60s (still starting, or stuck: see the core log)"
fi

say "Crash test: Seeker Core"
OLD="$(service_pid "$CORE_LABEL")"
if [ -n "$OLD" ]; then
  kill -9 "$OLD"
  if wait_until 30 sh -c "P=\$(launchctl print $DOMAIN/$CORE_LABEL 2>/dev/null | awk '/^[[:space:]]*pid = / {print \$3; exit}'); [ -n \"\$P\" ] && [ \"\$P\" != $OLD ]"; then
    pass "launchd restarted Seeker Core (pid $OLD -> $(service_pid "$CORE_LABEL"))"
  else fail "Seeker Core was not restarted"; fi
  if wait_until 45 node_connected; then pass "$NODE reconnected after the Core restart"; else fail "$NODE did not reconnect"; fi
else fail "skipped: Seeker Core not running"; fi

say "Crash test: $NODE"
OLD="$(service_pid "$NODE_LABEL")"
if [ -n "$OLD" ]; then
  kill -9 "$OLD"
  if wait_until 30 sh -c "P=\$(launchctl print $DOMAIN/$NODE_LABEL 2>/dev/null | awk '/^[[:space:]]*pid = / {print \$3; exit}'); [ -n \"\$P\" ] && [ \"\$P\" != $OLD ]"; then
    pass "launchd restarted $NODE (pid $OLD -> $(service_pid "$NODE_LABEL"))"
  else fail "$NODE was not restarted"; fi
  if wait_until 45 node_connected; then pass "$NODE reconnected"; else fail "$NODE did not reconnect"; fi
else fail "skipped: $NODE not running"; fi

say "Audit"
if elegana core status --dir "$CORE_DIR" 2>/dev/null | grep -q '"audit_chain_ok": true'; then
  pass "Seeker Core audit chain verifies"
else fail "audit chain check failed"; fi

if grep -q Traceback "$BASE/logs/core.log" "$BASE/logs/node-$NODE.log" 2>/dev/null; then
  fail "a Python error appears in the logs (see $BASE/logs)"
else pass "no Python errors in the logs"; fi

echo
if [ $FAIL -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED: send the output above and the last 30 lines of each log in $BASE/logs"; fi
exit $FAIL
