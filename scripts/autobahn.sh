#!/usr/bin/env bash
# Runs the Autobahn WebSocket testsuite — the conformance suite for RFC 6455 —
# against our WebSocket, both ways and with the default limits:
#
#   server  Autobahn's fuzzing client against the two ports of otf-http-server's
#           `conformance` example: HTTP requests upgraded, with the connection
#           split in two, and `accept_websocket`, with it whole.
#   client  Autobahn's fuzzing server, driven by otf-http-client's `autobahn`
#           example.
#
# Cases 12 and 13 (permessage-deflate) are excluded: no extension is
# negotiated. Every other case must be OK, NON-STRICT or INFORMATIONAL — never
# FAILED. The image is pinned by digest and nothing is installed. It runs under
# docker or podman (ENGINE= picks one). No bind mounts — Docker Desktop has none
# — so the config goes in on stdin and the reports come out with `cp`. Under
# Docker Desktop the container reaches the host as host.docker.internal, so the
# servers under test bind every interface for the run; elsewhere the container
# shares the host's network.
#
# The three agents run at once: each case is one connection, mostly waiting.
#
# Usage:  scripts/autobahn.sh               (both)
#         scripts/autobahn.sh server
#         KEEP_REPORTS=dir scripts/autobahn.sh client
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# crossbario/autobahn-testsuite 25.10.1.
IMAGE=docker.io/crossbario/autobahn-testsuite@sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074
ENGINE="${ENGINE:-$(command -v docker || command -v podman || true)}"
[ -n "$ENGINE" ] || { echo "autobahn.sh needs docker or podman" >&2; exit 1; }
if "$ENGINE" info --format '{{.OperatingSystem}}' 2>/dev/null | grep -q "Docker Desktop"; then
  BIND=0.0.0.0
  HOST=host.docker.internal
  NET=(--add-host=host.docker.internal:host-gateway)
else
  BIND=127.0.0.1
  HOST=127.0.0.1
  NET=(--network host)
fi
MODE="${1:-both}"
UPGRADE_PORT=19001
SERVE_PORT=19002
FUZZ_PORT=19003
# Names our containers, and nobody else's.
RUN="otf-http-autobahn-$$"

for port in $UPGRADE_PORT $SERVE_PORT $FUZZ_PORT; do
  if (echo > "/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "autobahn.sh: port $port is already in use" >&2
    exit 1
  fi
done

tmp="$(mktemp -d)"
pids=()
containers=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for c in "${containers[@]}"; do "$ENGINE" rm -f "$c" >/dev/null 2>&1 || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/reports"

cargo build --release -p otf-http-server --example conformance \
  -p otf-http-client --example autobahn

# wstest in a named container, its config on stdin (written to /config.json),
# so its reports can be copied out afterwards.
wstest() { # name mode config [engine args...]
  local name="$1" mode="$2" config="$3"
  shift 3
  "$ENGINE" run -i --name "$name" "${NET[@]}" "$@" "$IMAGE" \
    sh -c "cat > /config.json && exec wstest -m $mode -s /config.json" < "$config"
}

# Tallies Autobahn's verdicts from its index.json, and fails on any FAILED or on a
# case without a verdict.
verdicts() { # index.json cases
  python3 - "$1" "$2" <<'PY'
import json, sys
index = json.load(open(sys.argv[1]))
bad = 0 if index else 1
for agent, cases in sorted(index.items()):
    tally = {}
    for case, result in cases.items():
        verdict = result["behavior"]
        close = result.get("behaviorClose", "OK")
        if close == "FAILED":
            verdict = "FAILED"
        tally[verdict] = tally.get(verdict, 0) + 1
        if verdict == "FAILED":
            bad += 1
            print(f"  FAILED {agent} {case}")
    if len(cases) != int(sys.argv[2]):
        bad += 1
        print(f"  {agent}: {len(cases)} verdicts for {sys.argv[2]} cases")
    print(f"{agent}: " + ", ".join(f"{n} {v}" for v, n in sorted(tally.items())))
sys.exit(1 if bad else 0)
PY
}

# Runs Autobahn's fuzzing client against one of our ports.
server_agent() { # name port
  local name="$1" port="$2" want="" ran=0 attempt
  cat > "$tmp/$name.json" <<JSON
{
  "outdir": "/reports/servers",
  "servers": [{ "agent": "$name", "url": "ws://$HOST:$port" }],
  "cases": ["*"],
  "exclude-cases": ["12.*", "13.*"],
  "exclude-agent-cases": {}
}
JSON
  # Autobahn's fuzzing client ends its run without a word when a connection
  # is refused — which Docker Desktop's host gateway does now and then under
  # a burst — so a short run is detected, retried once, and never counted.
  for attempt in 1 2; do
    "$ENGINE" rm -f "$RUN-$name" >/dev/null 2>&1 || true
    wstest "$RUN-$name" fuzzingclient "$tmp/$name.json" > "$tmp/$name.log" 2>&1 || true
    rm -rf "$tmp/reports/$name" && mkdir -p "$tmp/reports/$name"
    "$ENGINE" cp "$RUN-$name:/reports/servers/." "$tmp/reports/$name" >/dev/null
    want="$(sed -n 's/^Ok, will run \([0-9]*\) test cases.*/\1/p' "$tmp/$name.log")"
    ran="$(grep -c '^Running test case' "$tmp/$name.log" || true)"
    [ -n "$want" ] && [ "$ran" = "$want" ] && break
    echo "$name: Autobahn stopped after $ran of ${want:-?} cases (attempt $attempt)" >&2
  done
  if [ -z "$want" ] || [ "$ran" != "$want" ]; then
    echo "$name: incomplete run — not a result" >&2
    return 1
  fi
  verdicts "$tmp/reports/$name/index.json" "$want"
}

# Runs our client against Autobahn's fuzzing server.
client_agent() {
  cat > "$tmp/fuzzingserver.json" <<JSON
{
  "url": "ws://0.0.0.0:$FUZZ_PORT",
  "outdir": "/reports/clients",
  "cases": ["*"],
  "exclude-cases": ["12.*", "13.*"],
  "exclude-agent-cases": {}
}
JSON
  # The container first, then wstest inside it: cleanup always has a
  # container to remove, and readiness is the server answering, not the
  # published port (which accepts before anything inside listens).
  local name="$RUN-fuzzingserver" cases
  "$ENGINE" run -d --name "$name" -p "127.0.0.1:$FUZZ_PORT:$FUZZ_PORT" \
    --entrypoint sleep "$IMAGE" infinity >/dev/null
  "$ENGINE" exec -i "$name" sh -c "cat > /config.json" < "$tmp/fuzzingserver.json"
  "$ENGINE" exec -d "$name" sh -c "wstest -m fuzzingserver -s /config.json > /wstest.log 2>&1"
  for _ in $(seq 150); do
    curl -sf -o /dev/null "http://127.0.0.1:$FUZZ_PORT/" && break
    sleep 0.2
  done
  cases="$(target/release/examples/autobahn "$FUZZ_PORT" client)" || return 1
  "$ENGINE" cp "$name:/reports/clients" "$tmp/reports/client" >/dev/null
  verdicts "$tmp/reports/client/index.json" "${cases% cases}"
}

agents=()
if [ "$MODE" = both ] || [ "$MODE" = server ]; then
  target/release/examples/conformance "$BIND" "$UPGRADE_PORT" "$SERVE_PORT" &
  pids+=($!)
  for _ in $(seq 50); do
    (echo > "/dev/tcp/127.0.0.1/$SERVE_PORT") 2>/dev/null && break
    sleep 0.1
  done
  # One run per agent: Autobahn's multi-server mode stops a later agent short
  # once an earlier one's connections start closing early.
  containers+=("$RUN-server-upgrade" "$RUN-server-accept")
  server_agent server-upgrade "$UPGRADE_PORT" & agents+=($!)
  server_agent server-accept "$SERVE_PORT" & agents+=($!)
fi
if [ "$MODE" = both ] || [ "$MODE" = client ]; then
  containers+=("$RUN-fuzzingserver")
  client_agent & agents+=($!)
fi
status=0
for agent in "${agents[@]}"; do wait "$agent" || status=1; done

if [ -n "${KEEP_REPORTS:-}" ]; then
  rm -rf "$KEEP_REPORTS" && cp -r "$tmp/reports" "$KEEP_REPORTS"
  cp "$tmp"/*.log "$KEEP_REPORTS"/ 2>/dev/null || true
  echo "reports: $KEEP_REPORTS"
fi
exit $status
