# Shared settings for the macOS service scripts. Bash 3.2 compatible (macOS default bash).
BASE="${ELEGANA_HOME:-$HOME/Elegana}"
PORT="${PORT:-7443}"
NODE="${NODE_ID:-sim-node-1}"
AGENTS="${LAUNCH_AGENTS_DIR:-$HOME/Library/LaunchAgents}"
CORE_LABEL="com.elegana.seeker-core"
NODE_LABEL="com.elegana.seed-node.$NODE"
DOMAIN="gui/$(id -u)"
VPY="$BASE/venv/bin/python"
CORE_DIR="$BASE/data/core"
OWNER_DIR="$BASE/data/owner"
NODE_DIR="$BASE/data/nodes/$NODE"

say() { printf '\n== %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
elegana() { (cd "$BASE/app" && "$VPY" -m elegana "$@"); }

node_connected() {
  elegana core status --dir "$CORE_DIR" 2>/dev/null |
    "$VPY" -c 'import json,sys; sys.exit(0 if sys.argv[1] in json.load(sys.stdin).get("connected",[]) else 1)' "$NODE" 2>/dev/null
}

service_pid() {
  launchctl print "$DOMAIN/$1" 2>/dev/null | awk '/^[[:space:]]*pid = / {print $3; exit}'
}

wait_until() { # wait_until SECONDS command...
  local limit=$1; shift
  local i=0
  while [ $i -lt $((limit * 2)) ]; do
    if "$@"; then return 0; fi
    sleep 0.5; i=$((i + 1))
  done
  return 1
}
