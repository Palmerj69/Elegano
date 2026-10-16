#!/bin/bash
# Installs Seeker Core and one simulated Seed Node as launchd services for this macOS user.
# Safe to run again: it upgrades the app and keeps keys, certificates and data.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
. "$HERE/common.sh"
PY="${PYTHON:-/usr/local/bin/python3.12}"
MODULES="${NODE_MODULES:-sim.recorder,sim.actuator}"

[ "$(uname -s)" = Darwin ] || [ -n "${ELEGANA_TEST:-}" ] || die "This installer is for macOS."
[ -f "$SRC/elegana/__init__.py" ] || die "Can't find the elegana package next to this script."
case "$BASE" in
  "$HOME/Documents"*|"$HOME/Desktop"*|"$HOME/Downloads"*)
    die "ELEGANA_HOME can't be in Documents, Desktop or Downloads: macOS blocks background services there." ;;
esac

say "1. Checking Python ($PY)"
[ -x "$PY" ] || die "No Python at $PY. Install Python 3.12 from python.org, or run with PYTHON=/path/to/python3."
"$PY" -c 'import ssl,sys; sys.exit(0 if ssl.HAS_TLSv1_3 and sys.version_info >= (3, 9) else 1)' ||
  die "$PY has no TLS 1.3 (Apple's /usr/bin/python3 doesn't). Use the python.org Python."

say "2. Stopping any running Elegana services"
launchctl bootout "$DOMAIN/$NODE_LABEL" 2>/dev/null || true
launchctl bootout "$DOMAIN/$CORE_LABEL" 2>/dev/null || true

say "3. Copying the app to $BASE/app"
mkdir -p "$BASE/logs" "$BASE/data" "$BASE/bin"
chmod 700 "$BASE" "$BASE/data"
rm -rf "$BASE/app.new" && mkdir -p "$BASE/app.new"
cp -R "$SRC/elegana" "$SRC/scripts" "$SRC/pyproject.toml" "$SRC/README.md" "$BASE/app.new/"
find "$BASE/app.new" -name __pycache__ -prune -exec rm -rf {} +
rm -rf "$BASE/app.old"
if [ -d "$BASE/app" ]; then mv "$BASE/app" "$BASE/app.old"; fi
mv "$BASE/app.new" "$BASE/app" && rm -rf "$BASE/app.old"
head -1 "$BASE/app/README.md"

say "4. Python environment ($BASE/venv)"
if [ ! -x "$VPY" ] || ! "$VPY" -c 'import ssl,sys; sys.exit(0 if ssl.HAS_TLSv1_3 else 1)' 2>/dev/null; then
  rm -rf "$BASE/venv" && "$PY" -m venv "$BASE/venv"
fi
"$VPY" -c 'import cryptography' 2>/dev/null ||
  "$VPY" -m pip install -q --disable-pip-version-check "cryptography>=42" ||
  die "Couldn't install cryptography. Check the internet connection and run this again."
"$VPY" -c 'import ssl, cryptography; print("  ", ssl.OPENSSL_VERSION, "| TLS 1.3:", ssl.HAS_TLSv1_3, "| cryptography", cryptography.__version__)'

say "5. Household identity (kept if it already exists)"
if [ ! -f "$OWNER_DIR/public/root.crt" ]; then
  elegana owner init --dir "$OWNER_DIR"
else
  echo "   owner keys: already set up"
fi
if [ ! -f "$CORE_DIR/core.crt" ]; then
  elegana core init --dir "$CORE_DIR" >/dev/null
  elegana owner issue-core --dir "$OWNER_DIR" --csr "$CORE_DIR/core.csr" --out "$CORE_DIR/core.crt" >/dev/null
  cp "$OWNER_DIR/public/revocations.json" "$CORE_DIR/"
  echo "   Seeker Core: certificate issued"
else
  echo "   Seeker Core: already has a certificate"
fi
cp "$OWNER_DIR/public/root.crt" "$OWNER_DIR/public/issuer.crt" "$CORE_DIR/"
if [ ! -f "$NODE_DIR/node.crt" ]; then
  CODE="$(elegana node init --dir "$NODE_DIR" --id "$NODE" | awk '/Pairing code/ {print $NF}')"
  [ -n "$CODE" ] || die "Node init didn't print a pairing code."
  elegana owner pair-node --dir "$OWNER_DIR" --csr "$NODE_DIR/node.csr" --modules "$MODULES" \
    --out "$NODE_DIR/node.crt" --code "$CODE" >/dev/null
  echo "   $NODE: paired (code $CODE)"
else
  echo "   $NODE: already paired"
fi
cp "$OWNER_DIR/public/root.crt" "$OWNER_DIR/public/issuer.crt" "$NODE_DIR/"

say "6. Writing launchd service files to $AGENTS"
"$VPY" - "$AGENTS" "$BASE" "$VPY" "$PORT" "$NODE" "$CORE_LABEL" "$NODE_LABEL" <<'PYEOF'
import os, plistlib, sys
agents, base, vpy, port, node, core_label, node_label = sys.argv[1:]
os.makedirs(agents, exist_ok=True)

def write(label, args, log):
    plist = {
        "Label": label,
        "ProgramArguments": [vpy, "-m", "elegana", *args],
        "WorkingDirectory": f"{base}/app",
        "RunAtLoad": True,
        "KeepAlive": True,          # restart after a crash or any exit
        "ThrottleInterval": 5,      # at most one restart every 5 seconds
        "ExitTimeOut": 15,          # time allowed for a clean shutdown after SIGTERM
        "ProcessType": "Background",
        "EnvironmentVariables": {"PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"},
        "StandardOutPath": f"{base}/logs/{log}.log",
        "StandardErrorPath": f"{base}/logs/{log}.log",
    }
    path = os.path.join(agents, label + ".plist")
    with open(path, "wb") as f:
        plistlib.dump(plist, f)
    print("  ", path)

write(core_label, ["core", "run", "--dir", f"{base}/data/core", "--host", "127.0.0.1", "--port", port], "core")
write(node_label, ["node", "run", "--dir", f"{base}/data/nodes/{node}", "--core", f"127.0.0.1:{port}"], f"node-{node}")
PYEOF

cat > "$BASE/bin/elegana" <<SH
#!/bin/bash
cd "$BASE/app" && exec "$VPY" -m elegana "\$@"
SH
chmod +x "$BASE/bin/elegana"

say "7. Starting the services"
launchctl bootstrap "$DOMAIN" "$AGENTS/$CORE_LABEL.plist"
wait_until 20 test -S "$CORE_DIR/admin.sock" || die "Seeker Core didn't start. See $BASE/logs/core.log"
launchctl bootstrap "$DOMAIN" "$AGENTS/$NODE_LABEL.plist"
wait_until 30 node_connected || die "$NODE didn't connect. See $BASE/logs/node-$NODE.log and $BASE/logs/core.log"
echo "   Seeker Core (pid $(service_pid "$CORE_LABEL")) and $NODE (pid $(service_pid "$NODE_LABEL")) are running and connected."

say "Installed"
echo "   App:      $BASE/app"
echo "   Data:     $BASE/data   (owner keys are here for now; see the README)"
echo "   Logs:     $BASE/logs"
echo "   Command:  $BASE/bin/elegana core status --dir $CORE_DIR"
