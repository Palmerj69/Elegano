# Elegana Seeker Core — Prototype 0.2.5

## Unreleased: availability observations (branch `feature/uptime-availability`)

- **Core now knows what an outside monitor sees.** Uptime Kuma reports nodes and services (Ollama, the Shim, StackChan...) as up or down, and Core keeps that as a separate **observed** state next to declared, verified and available.
- **Observations only subtract.** A fresh "down" or "maintenance" makes a target unusable, and commands to that node are denied with `node_observed_down`. No observation can make anything usable: a disconnected or unverified node stays unusable however "up" Kuma says it is, and an "up" never stands in for a grant.
- **Stale data expires.** Observations older than 3 minutes read as `unknown`, so a dead monitor can't freeze an old picture in place.
- **A separate `observe.sock` (mode 0600)** accepts only `observe` requests. Whatever holds it can't submit commands, import grants, touch stops or read status. Only status changes go into the audit chain, so a 30-second poll doesn't flood it.
- **`core availability`** (admin op `availability`) is the view the Router reads before it picks a model or node: `usable` per target.
- **`uptime run`** polls Kuma's `/metrics` and feeds Core. A JSON map decides which Kuma monitors count; unlisted ones are ignored.

```bash
# uptime-map.json: {"targets": {"Ollama": {"target": "ollama", "kind": "service"},
#                               "Robocar": {"target": "robocar", "kind": "node"}}}
python -m elegana uptime run --dir ~/Elegana/data/core --map uptime-map.json \
    --kuma http://robocar.local:3001 --api-key-file ~/Elegana/data/kuma.key
python -m elegana core availability --dir ~/Elegana/data/core
PYTHONPATH=. python3 tests/test_observations.py      # 46 checks
```

## Changes in 0.2.5

- **The node never waits forever for Core.** The TLS connection and Core's reply to the node's hello each have a 15-second limit. If Core accepts a connection but stalls, which can happen right after a reboot on a busy Mac, the node gives up and retries.
- **Timestamps on every service log line,** for example `2026-10-13T00:02:32-05:00 [core] starting`.
- **A smarter service check.** It waits up to 60 seconds for Core to answer, then up to 60 more for the node, prints how long each took, and says which one wasn't ready. Before, it allowed 15 seconds in total.
- **44 Python tests** (1 new: the node retries when Core accepts a connection and never answers).

## Changes in 0.2.4

- **Background services on macOS.** `scripts/macos/install-services.sh` installs Seeker Core and the simulated node as launchd services. They start at login and are restarted automatically if they crash. See [Running as background services](#running-as-background-services-macos).
- **Clean shutdown on SIGTERM.** launchd stops services with SIGTERM. Core and the node now shut down cleanly and log `stopped`, instead of being cut off.
- **Service check.** `scripts/macos/check-services.sh` confirms both services are running and connected, then kills each one hard and confirms launchd restarts it and the node reconnects.
- **43 Python tests** (4 new: clean SIGTERM shutdown for Core and the node, and reconnection after each one crashes and restarts).

## Changes in 0.2.3

- **TLS 1.3 check at startup.** Core and nodes refuse to start on a Python whose `ssl` module lacks TLS 1.3, with a clear message, instead of failing during the handshake. Apple's `/usr/bin/python3` (3.9.6, LibreSSL 2.8.3) is one of these.
- **Mac mini:** the full suite passes on python.org Python 3.12.0 with TLS 1.3. See [Mac mini test results](#mac-mini-test-results).
- **39 Python tests** (2 new runtime checks).

## Changes in 0.2.2

- **Runs on Python 3.9 and newer** (was 3.11). No code changes were needed: every module already uses `from __future__ import annotations`, so type hints like `str | None` are never evaluated at runtime. Only `requires-python` was blocking installs.
- **Clean shutdown:** Core waits for node connection handlers to record their disconnects before it closes its database. Before this fix, a harmless-looking `Cannot operate on a closed database` error was printed and the disconnect could go unrecorded.
- **Tests use the built-in `unittest`.** pytest isn't required.

## Changes in 0.2.1

- **Stop targets fail closed.** A stop must name something that exists: `*`, a whole module (`sim.actuator`) or one capability (`sim.actuator/pulse`). Unknown or malformed targets are refused with `unknown_scope` or `malformed_scope` by Core and again by the node. Nothing is acknowledged as "stopped" unless it really is.
- **No dot splitting anywhere.** Module names contain dots, so splitting on the first or the last dot both get it wrong for some stops (the last dot misreads `sim.actuator` as module `sim`). Core sends `module` and `capability` as separate fields, and the node never parses scope strings.
- **Strict names.** Modules are lowercase dot-separated segments and capabilities are lowercase with underscores, 31 characters at most (the same limit the firmware uses). Module lists have their whitespace stripped, and empty entries are refused.
- **The node cuts outputs first,** then saves the stop and reads it back. If saving fails, it reports `stop_storage_failed` instead of "stopped".
- **Partial stops are reported.** If any target node is offline or refuses, Core's reply is `partial` with a per-node result.
- **The CLI prints `refused: <reason>`** instead of a traceback.
- **New `firmware/` folder:** the first ESP32-S3 component for Seeker Safe on the node (see `firmware/README.md`).
- **37 Python tests** (up from 25) and 188 firmware host checks.

Increment 1 of the software-first build: **a simulated Seed Node running as a separate process**, connected to Seeker Core over mutual TLS 1.3. It implements the identity and authority rules in Elegana Book Two v3.1.

This is a software prototype. It does not control physical devices, connect to any AI model, or install background services. Nothing here has been tested on your Mac yet.

## Running as background services (macOS)

`scripts/macos/install-services.sh` sets everything up in `~/Elegana`:

| Path | Contents |
| --- | --- |
| `~/Elegana/app` | A copy of the code. Services never run from Downloads or Documents, because macOS blocks background services from reading those folders |
| `~/Elegana/venv` | A Python environment built from the python.org Python 3.12 |
| `~/Elegana/data/owner`, `core`, `nodes/sim-node-1` | Keys, certificates and databases, created on the first run |
| `~/Elegana/logs` | `core.log` and `node-sim-node-1.log` |
| `~/Library/LaunchAgents/com.elegana.seeker-core.plist` | The Seeker Core service |
| `~/Library/LaunchAgents/com.elegana.seed-node.sim-node-1.plist` | The simulated node's service |

Running the installer again upgrades the app and keeps all keys, certificates and data.

### Everyday commands

```zsh
bash ~/Elegana/app/scripts/macos/check-services.sh                     # status and crash-recovery test
~/Elegana/bin/elegana core status --dir ~/Elegana/data/core            # Core's view
tail -f ~/Elegana/logs/core.log ~/Elegana/logs/node-sim-node-1.log     # live logs (Ctrl-C to quit)
launchctl kickstart -k gui/$(id -u)/com.elegana.seeker-core            # restart Core
bash ~/Elegana/app/scripts/macos/uninstall-services.sh                 # remove services, keep data
```

### Limits of this step

- **The services start when you log in, not at power-on.** These are per-user LaunchAgents. For unattended restarts, turn on automatic login for this account (System Settings → Users & Groups). macOS doesn't allow automatic login while FileVault is on. Running before login needs a LaunchDaemon under a dedicated service account, which is the next step.
- **Owner keys are on the hub.** The installer puts `data/owner` on the Mac mini so everything works in one step. Book Two wants the Seeker Root of Trust and the owner approval key kept off the hub. Move `data/owner/root/root.key` to offline storage after installing.
- **Local connections only.** Core listens on 127.0.0.1, so nothing on the network can reach it yet, and macOS's firewall won't ask about it.
- **macOS may show a "Background Items Added" notice** for Python. Leave it allowed, or the services won't start at login.

## Mac mini test results

These results come from the household Mac mini on October 12, 2026. The first runs used 0.2.2 under Codex. The full run used 0.2.3 in Terminal with the python.org Python 3.12.0 installer. 0.2.3 adds only the TLS 1.3 startup check and its two tests, so the application code is otherwise the same as 0.2.2.

### Runtimes found

| Python | SSL library | TLS 1.3 | cryptography | Can run Core and nodes |
| --- | --- | --- | --- | --- |
| Apple `/usr/bin/python3` 3.9.6 | LibreSSL 2.8.3 | No | 50.0.2 | No |
| Codex's local Python 3.12.14 | OpenSSL 3.5.8 | Yes | 50.0.2 | Yes |
| python.org Python 3.12.0 (`/usr/local/bin/python3.12`) | OpenSSL 3.0.11 (19 Sep 2023) | Yes | 50.0.2 | Yes |

### Results

| Check | Runtime | Result |
| --- | --- | --- |
| Policy and scope tests (18 that don't use the network) | Apple Python 3.9.6 | **18 passed** |
| ESP32-S3 firmware host checks | Apple clang (run under Codex) | **188 checks, 0 failures** |
| Node-process tests (19, mutual TLS over local connections) | Apple Python 3.9.6, inside the Codex sandbox | **19 errors:** `PermissionError: [Errno 1] Operation not permitted` |
| Full suite with TLS 1.3 (0.2.3) | python.org Python 3.12.0 + OpenSSL 3.0.11, in Terminal | **Ran 39 tests in 16.9 s, OK** (twice) |
| launchd services + crash test (0.2.4) | `~/Elegana/venv` (Python 3.12.0) | **All 9 checks passed**: both services restarted after `kill -9`, node reconnected |
| Reboot (0.2.4), check run automatically 1 minute after login | same | **8 of 9 passed.** Both services started on their own. The node wasn't connected yet when the check looked (load average 238). The node log shows it retrying while Core started, then connecting by itself. A manual check a few minutes later: **all 9 passed** |

### What the results mean

- **No test assertion failed.** All 19 errors came from the Codex sandbox, which blocks programs from opening local network connections. The tests stopped before any TLS or application logic ran.
- **Apple's Python can't run Seeker Core.** Even outside the sandbox, its LibreSSL 2.8.3 has no TLS 1.3, which Book Two requires. 0.2.3 now refuses to start on it with a clear message.
- **The full suite passes on macOS** with an OpenSSL Python. Seeker Core and the separate node process connect over mutual TLS 1.3 on the Mac mini.

### What the reboot showed

The services come back after a restart without anyone touching them. In the first minute after login, the Mac was so busy that Core took longer to start than the old 15-second check allowed. 0.2.5 waits up to 60 seconds, reports how long Core and the node took, and makes sure the node can't stay stuck on a stalled connection.

### Repeating the run

```zsh
cd ~/Documents/elegana-023/elegana-seeker
.venv/bin/python -m unittest discover -s tests -t .     # Ran 39 tests ... OK
```

### Setup notes from the Mac

- **Apple's pip 21.2.4 is too old** to install this project in editable mode, but you don't need to install it to run the tests.
- **pip 26.1 and later require Python 3.10 or newer,** so don't use them to set up a 3.9 environment.
- **zsh stops with "no matches found"** when a pattern like `python3*` matches nothing. Run `setopt nullglob` before loops that use patterns like that.
- **Downloaded zips can be renamed** (for example `... 2.zip`). Check the version before unzipping: `unzip -p FILE.zip elegana-seeker/README.md | head -1`.

## What's new since 0.1

Prototype 0.1 code wasn't available, so the policy core was rebuilt from the Design Book spec. The eight 0.1 validation scenarios are in `tests/test_policy.py` and pass.

| Book Two rule | How it's built |
| --- | --- |
| Root of trust outside Core (§8, H1) | `owner init` creates an offline **Seeker Root of Trust**, a separate **issuer**, and an **owner approval key**. Core gets only the public certificates, and refuses to start if a root, issuer or owner key is anywhere in its directory |
| Certificates are identity, never permission (§8, H2) | Each node generates its own key. Its **Seeker Certificate** (signed by the issuer) lists its role and the modules it may host |
| Pairing stops rogue devices | The node shows a pairing code, and the owner's tool signs only if the code matches |
| Time-limited, scoped permissions (§4, H3) | Grants are issuer-signed tokens bound to one node, module and capability. Lifetime caps by tier: A0 7 days, A1 24 hours, A2 1 hour, A3 15 minutes (prototype values) |
| Safety floor | The manifest's safety class sets the minimum tier (`none` is A1, `guarded` is A2, `safety-critical` is A3). A lower-tier grant is refused |
| Core compromise (§7) | The **node re-checks everything** against its own pinned root and issuer: grant signature, scope, expiry, revocation and tier. A Core-forged grant is rejected |
| A3 needs owner approval signed outside Core | The owner approval is bound to the exact command ID and payload hash, and can't be reused |
| Expiry enters safe mode (§4) | When a grant lapses, the capability enters its safe operating mode (the simulated actuator's output goes off). The rest of the device keeps working |
| Reconnection doesn't restore authority (§4, §6) | Expired authority stays expired across reconnects. Only a new owner grant restores it. Revocations are re-checked on every connection before anything runs |
| Stopping is always allowed. Restarting is earned | Any authenticated Core can stop a capability. Clearing a stop needs an owner approval. Stops persist across restarts |
| Idempotent commands | A repeated command ID returns its stored evidence, and an ID reused with different contents is rejected, on both Core and the node |
| Offline audit (§2) | Every node decision goes into a hash-chained local log. On reconnect, Core checks the chain and appends it to the household history |
| Revocation (§5, H4) | Issuer-signed revocation lists with sequence numbers. Rollback to an older list is refused. A revoked node certificate is dropped and refused |
| Seeker Shield basics (§12) | TLS 1.3 only, mutual authentication, one connection per node, and devices from another household can't connect |

## Layout

```
elegana/
  crypto.py     Seeker Certificates, pairing codes, signed objects
  authority.py  action tiers, grants, approvals, revocations, stop scopes
  policy.py     Seeker Core policy (rebuilt 0.1 core): registry, grants, stops, commands
  core.py       Core service: mutual-TLS listener for nodes plus local admin socket
  node.py       simulated Seed Node process: its own checks, effects, safe mode, audit
  owner.py      owner tools: root, issuer, pairing, grants, approvals, revocations
  audit.py      tamper-evident hash-chained log
  db.py         thread-safe SQLite wrapper
  cli.py        python -m elegana {owner,core,node} ...
tests/
  test_policy.py        8 original 0.1 scenarios + 2 new
  test_node_process.py  19 tests with the node as a real separate OS process
  test_services.py      4 tests: clean SIGTERM shutdown and crash recovery
  test_runtime.py       2 tests: TLS 1.3 startup check
  test_scopes.py        8 tests for stop-target parsing and name rules
firmware/components/seeker_safe/   ESP32-S3 node enforcement (C, ESP-IDF) + host tests
scripts/demo.sh         full walk-through from the command line
scripts/macos/          install-services.sh, check-services.sh, uninstall-services.sh (launchd)
```

## Setup on your Mac

You need Python 3.9 or newer **built with OpenSSL**, because Core and nodes only accept TLS 1.3. Apple's `/usr/bin/python3` uses LibreSSL 2.8.3 without TLS 1.3, so on a Mac use the [python.org](https://www.python.org/downloads/macos/) installer, Homebrew (`brew install python@3.12`) or uv (`uv python install 3.12`). Check with:

```bash
python -c "import ssl; print(ssl.OPENSSL_VERSION, ssl.HAS_TLSv1_3)"   # must print OpenSSL ... True
```

pytest isn't needed, because the tests use Python's built-in `unittest`. Installing the package is optional for running the tests.

```bash
cd elegana-seeker
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
python -m unittest discover -s tests -t .    # 43 tests, about 20 seconds
./scripts/demo.sh                             # full walk-through in ~/elegana-demo
```

## Running it by hand

Use three terminals. Directory names are only examples. In a real setup, `owner/` lives on a different machine from the hub, and `owner/root/root.key` goes onto offline storage after `init`.

```bash
# Owner (not on the hub)
python -m elegana owner init --dir owner

# Seeker Core
python -m elegana core init --dir core
python -m elegana owner issue-core --dir owner --csr core/core.csr --out core/core.crt
cp owner/public/{root.crt,issuer.crt,revocations.json} core/
python -m elegana core run --dir core --port 7443

# Node (prints a pairing code; the owner tool asks you to confirm it matches)
python -m elegana node init --dir node1 --id sim-node-1
python -m elegana owner pair-node --dir owner --csr node1/node.csr --modules sim.recorder,sim.actuator --out node1/node.crt
cp owner/public/{root.crt,issuer.crt} node1/
python -m elegana node run --dir node1 --core 127.0.0.1:7443

# Grant, send, stop
python -m elegana owner grant --dir owner --node sim-node-1 --module sim.recorder --capability record_entry --tier A1 --seconds 600 --out g.json
python -m elegana core grant --dir core g.json
python -m elegana core send --dir core --id c1 --node sim-node-1 --module sim.recorder --capability record_entry --params '{"text":"hi"}'
python -m elegana core stop --dir core --node sim-node-1 --scope sim.recorder
python -m elegana core status --dir core
```

Stop scopes are `*`, `<module>` or `<module>/<capability>`, for example `sim.actuator/pulse`. Anything else is refused.

## Simulated capabilities

| Capability | Safety class | Minimum tier | Effect |
| --- | --- | --- | --- |
| `sim.recorder/record_entry` | none | A1 Routine | Writes a text entry to the node's database, then reads it back as evidence |
| `sim.actuator/pulse` | safety-critical | A3 Critical | Records a simulated pulse of 1–1000 ms (a local limit the node enforces). Output returns to off |

## Known limits (honest list)

- **Same OS user.** The owner, Core and node directories are separated by folder and file permissions (keys are `0600`), not by separate accounts or hardware. On the household hub, run Core under its own account and keep `owner/` on another machine.
- **Keys are files.** Nothing uses the TPM, Secure Enclave or ESP32-S3 key storage yet (Book Two H1, H15).
- **No mDNS discovery or network pairing.** Pairing happens through files and code comparison on the command line.
- **The admin socket is trusted.** Anyone who can open `core/admin.sock` can submit commands. Grants and approvals still have to be owner-signed, but local administration isn't yet a full security boundary.
- **Grants aren't renewed automatically.** Every grant comes from the owner tool. The constrained issuer service for routine renewals is a later increment.
- **Uncertain outcomes stay uncertain.** If a node doesn't answer within the timeout, the command is recorded as `uncertain` and never retried. There's no status-reconciliation flow yet.
- **Tested on Linux with Python 3.9, 3.10, 3.11 and 3.14.** The full suite also passes on the Mac mini with python.org Python 3.12.0 (see [Mac mini test results](#mac-mini-test-results)). Apple's built-in Python can't run Core or nodes.

## Next increments (from the Design Book)

1. Run before login: a LaunchDaemon under a dedicated service account, with the owner keys moved off the hub. Per-user launchd services are done in 0.2.4.
2. Onboarding: mDNS discovery and network pairing, with the Module Manifest and dependency model.
3. Memory and Model Adapters, with context authorization before any egress.
4. Lifecycle: signed updates, staging and rollback that keeps permissions and stops.
5. Remote access through WireGuard or self-hosted Headscale (Book Two H8).
