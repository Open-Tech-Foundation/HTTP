#!/usr/bin/env bash
# One 16 KiB WebSocket message sent to 1,000 connections, by ES-Runtime's broadcast
# and by otf-http-ws. Linux only: memory and CPU time come from /proc. Needs
# ../ES-Runtime and python3; the first build takes a few minutes and downloads V8.
#
#   ES-Runtime  its own broadcast: one message, shared
#   otf-http    a clone of one message for each connection
#   copied      the same with a copy for each, as before messages shared their payload
#
# The server has one thread on a core of its own, and the peers, in a process of
# their own, the upper half of the cores. A broadcast is over when every peer has the
# whole message; then the next one starts. Each run is a new process; the servers
# take turns in a random order. Reported per broadcast, as the median over the runs of
# each run's median (the mean for CPU time):
#
#   time    until every peer has it
#   CPU     the server's, user and system
#   peak    the most memory the server took over what it had with the connections
#           open and nothing sent
# and
#   kept    how much of that it still had after the last one
#
# It runs only on an idle machine: it waits up to five minutes for the load average
# of the last minute to fall under 1, which it is not after a build, and else fails.
#
#   scripts/bench-ws-broadcast.sh [runs]     (default 7: about a minute)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../bench"
runs="${1:-7}"
runtime=../../ES-Runtime
[ -d "$runtime" ] || { echo "bench-ws-broadcast.sh needs ES-Runtime beside this repository" >&2; exit 1; }

# ES-Runtime's own versions of what it uses.
[ -e Cargo.lock ] || cp "$runtime/Cargo.lock" Cargo.lock
cargo build --release --bin ws_broadcast

load() { cut -d' ' -f1 /proc/loadavg; }
idle() { awk -v now="$(load)" 'BEGIN { exit !(now < 1) }'; }
for _ in $(seq 60); do
    idle && break
    sleep 5
done
idle || { echo "bench-ws-broadcast.sh: the machine is busy: load $(load), needs under 1" >&2; exit 1; }

# Two descriptors for each connection would be plenty.
ulimit -n 4096
cpus="$(nproc)"
half=$((cpus / 2))
echo "otf-http $(git describe --always --dirty), ES-Runtime $(git -C "$runtime" describe --always --dirty)"
echo "$(rustc --version), load $(load), $cpus CPUs: one for the server, $((cpus - half)) for the peers"
python3 -I - "$runs" "$half-$((cpus - 1))" <<'PY'
import random, statistics, subprocess, sys

runs, peers = int(sys.argv[1]), sys.argv[2]
SERVERS = {"ES-Runtime": "es", "otf-http": "otf", "copied": "copied"}
CONNECTIONS, BROADCASTS = 1000, 100
taken = {name: [] for name in SERVERS}
for _ in range(runs):
    for name in random.sample(list(SERVERS), len(SERVERS)):
        out = subprocess.run(
            ["taskset", "-c", "0", "target/release/ws_broadcast", SERVERS[name],
             str(CONNECTIONS), str(BROADCASTS), peers],
            check=True, stdout=subprocess.PIPE, text=True,
        ).stdout
        taken[name].append([float(value) for value in out.split()])

print(f"{'':12}{'time ms':>10}{'CPU ms':>10}{'peak MiB':>11}{'kept MiB':>11}{'middle half of time':>22}")
for name, rows in taken.items():
    time, cpu, peak, kept = (statistics.median(column) for column in zip(*rows))
    print(f"{name:12}{time:10.2f}{cpu:10.2f}{peak / 1024:11.2f}{kept / 1024:11.2f}", end="")
    if runs > 1:
        low, _, high = statistics.quantiles([row[0] for row in rows], n=4)
        print(f"{f'{low:.2f} to {high:.2f}':>22}", end="")
    print()
PY
