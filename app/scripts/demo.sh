#!/usr/bin/env bash
# End-to-end demo of increment 1: owner, Seeker Core and a separate simulated Seed Node.
# Run from the project root:  ./scripts/demo.sh
set -euo pipefail

PY="${PYTHON:-python3}"
E="$PY -m elegana"
DEMO="${DEMO_DIR:-$HOME/elegana-demo}"
PORT="${PORT:-7443}"
NODE=sim-node-1

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
cleanup() { kill "${NODE_PID:-}" "${CORE_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT

rm -rf "$DEMO"; mkdir -p "$DEMO"
OWNER="$DEMO/owner"; CORE="$DEMO/core"; ND="$DEMO/$NODE"

say "1. Owner creates the Seeker Root of Trust, issuer and owner approval key (off the hub)"
$E owner init --dir "$OWNER"

say "2. Seeker Core generates its own key and asks the issuer for a Seeker Certificate"
$E core init --dir "$CORE"
$E owner issue-core --dir "$OWNER" --csr "$CORE/core.csr" --out "$CORE/core.crt"
cp "$OWNER/public/root.crt" "$OWNER/public/issuer.crt" "$OWNER/public/revocations.json" "$CORE/"

say "3. Node generates its own key (it never leaves the node) and pairs"
CODE=$($E node init --dir "$ND" --id "$NODE" | awk '/Pairing code/ {print $NF}')
echo "Node displays pairing code: $CODE"
$E owner pair-node --dir "$OWNER" --csr "$ND/node.csr" --modules sim.recorder,sim.actuator \
   --out "$ND/node.crt" --code "$CODE"
cp "$OWNER/public/root.crt" "$OWNER/public/issuer.crt" "$ND/"

say "4. Start Seeker Core and the node as separate processes (mutual TLS 1.3)"
$E core run --dir "$CORE" --port "$PORT" > "$DEMO/core.log" 2>&1 & CORE_PID=$!
sleep 1.5
$E node run --dir "$ND" --core "127.0.0.1:$PORT" > "$DEMO/node.log" 2>&1 & NODE_PID=$!
for _ in $(seq 1 40); do
  $E core status --dir "$CORE" | grep -q "\"$NODE\"" && break; sleep 0.25
done

say "5. No grant yet: declared and verified, but not authorized"
$E core send --dir "$CORE" --id cmd-1 --node $NODE --module sim.recorder --capability record_entry --params '{"text":"hello"}'

say "6. Owner grants record_entry at A1 (Routine) for 10 minutes"
$E owner grant --dir "$OWNER" --node $NODE --module sim.recorder --capability record_entry --tier A1 --seconds 600 --out "$DEMO/grant-rec.json"
$E core grant --dir "$CORE" "$DEMO/grant-rec.json"
$E core send --dir "$CORE" --id cmd-2 --node $NODE --module sim.recorder --capability record_entry --params '{"text":"hello"}'

say "7. Same command ID again: returns the stored evidence, no second effect"
$E core send --dir "$CORE" --id cmd-2 --node $NODE --module sim.recorder --capability record_entry --params '{"text":"hello"}'

say "8. A3 (Critical) pulse: grant alone is not enough, the owner must approve this exact command"
$E owner grant --dir "$OWNER" --node $NODE --module sim.actuator --capability pulse --tier A3 --seconds 600 --out "$DEMO/grant-act.json"
$E core grant --dir "$CORE" "$DEMO/grant-act.json"
$E core send --dir "$CORE" --id pulse-1 --node $NODE --module sim.actuator --capability pulse --params '{"duration_ms":200}'
$E owner approve --dir "$OWNER" --node $NODE --module sim.actuator --capability pulse --id pulse-2 --params '{"duration_ms":200}' --out "$DEMO/approve.json"
$E core send --dir "$CORE" --id pulse-2 --node $NODE --module sim.actuator --capability pulse --params '{"duration_ms":200}' --approval "$DEMO/approve.json"

say "9. Stop is always allowed; restarting needs an owner approval"
$E core stop --dir "$CORE" --node $NODE --scope sim.recorder
$E core send --dir "$CORE" --id cmd-3 --node $NODE --module sim.recorder --capability record_entry --params '{"text":"blocked"}'
$E owner approve --dir "$OWNER" --kind clear_stop --node $NODE --module sim.recorder --capability '*' --id clear-1 --out "$DEMO/clear.json"
$E core clear-stop --dir "$CORE" --node $NODE --scope sim.recorder --id clear-1 --approval "$DEMO/clear.json"

say "10. Status from Core and from the node"
$E core status --dir "$CORE"
$E core node-status --dir "$CORE" --node $NODE

say "Done. Logs: $DEMO/core.log and $DEMO/node.log"
