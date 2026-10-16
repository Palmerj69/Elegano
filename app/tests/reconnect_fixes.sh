#!/usr/bin/env bash
# End-to-end check, run from app/:  bash tests/reconnect_fixes.sh "$PWD" /tmp/elegana-check
# Checks: (4) stop set while node offline never reaches node; (1) node audit reset silently dropped.
set -uo pipefail
APP="$1"; D="$2"; PORT="${3:-7561}"
cd "$APP"; E="python3 -m elegana"; NODE=sim-node-1
rm -rf "$D"; mkdir -p "$D"; O="$D/owner"; C="$D/core"; N="$D/$NODE"
$E owner init --dir "$O" >/dev/null
$E core init --dir "$C" >/dev/null
$E owner issue-core --dir "$O" --csr "$C/core.csr" --out "$C/core.crt" >/dev/null
cp "$O/public/root.crt" "$O/public/issuer.crt" "$O/public/revocations.json" "$C/"
CODE=$($E node init --dir "$N" --id $NODE | awk '/Pairing code/ {print $NF}')
$E owner pair-node --dir "$O" --csr "$N/node.csr" --modules sim.recorder,sim.actuator --out "$N/node.crt" --code "$CODE" >/dev/null
cp "$O/public/root.crt" "$O/public/issuer.crt" "$N/"
$E core run --dir "$C" --port $PORT > "$D/core.log" 2>&1 & CP=$!
sleep 1.5
startnode() { $E node run --dir "$N" --core 127.0.0.1:$PORT >> "$D/node.log" 2>&1 & NP=$!; for _ in $(seq 1 40); do $E core status --dir "$C" 2>/dev/null | grep -q '"available": true' && break; sleep 0.25; done; sleep 0.5; }
startnode
$E owner grant --dir "$O" --node $NODE --module sim.recorder --capability record_entry --tier A1 --seconds 600 --out "$D/g.json" >/dev/null
$E core grant --dir "$C" "$D/g.json" >/dev/null
$E core send --dir "$C" --id c1 --node $NODE --module sim.recorder --capability record_entry --params '{"text":"hi"}' | grep -o '"status": "[a-z_]*"' | head -1 | sed 's/^/send before stop: /'
echo "--- BUG 4: stop while node offline"
kill $NP; wait $NP 2>/dev/null; sleep 1
$E core stop --dir "$C" --node $NODE --scope sim.recorder | grep -o '"nodes": {[^}]*}'
startnode
echo -n "node's own stops after reconnect: "; $E core node-status --dir "$C" --node $NODE | python3 -c "import sys,json; d=json.load(sys.stdin); n=d.get('node',d); print(json.dumps({k:v for k,v in (n.items() if isinstance(n,dict) else []) if k in ('stops','states','capabilities')}))"
echo "--- BUG 1: node audit reset (node database wiped)"
kill $NP; wait $NP 2>/dev/null; sleep 1
before=$(python3 - "$C/core.db" <<'PY'
import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); print(db.execute("SELECT count(*) FROM audit WHERE event='node_record'").fetchone()[0])
PY
)
rm -f "$N"/node.db "$N"/node.db-wal "$N"/node.db-shm
startnode
after=$(python3 - "$C/core.db" <<'PY'
import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); print(db.execute("SELECT count(*) FROM audit WHERE event='node_record'").fetchone()[0])
PY
)
echo "node records in Core before wipe: $before, after reconnect: $after (new records ingested: $((after-before)))"
python3 - "$C/core.db" <<'PY'
import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); print("reset/gap events in Core audit:", [r[0] for r in db.execute("SELECT event FROM audit WHERE event LIKE 'node_audit_%'")])
PY
kill $NP $CP 2>/dev/null; wait 2>/dev/null
echo "--- core.log tail"; tail -4 "$D/core.log"
