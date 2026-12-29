#!/usr/bin/env bash
# Our server against ES-Runtime's, answering the same requests from the same load
# generator, oha (cargo install oha), which is neither's. Linux only: a server's
# CPU time comes from /proc. Needs ../ES-Runtime and python3; the first build takes
# a few minutes and downloads V8.
#
#   get       small GETs on one connection, one after another
#   100x      small GETs on 100 connections
#   streams   small GETs on one connection, 50 at a time (HTTP/2 only)
#   download  1 MiB answers in 64 streamed pieces, on 8 connections
#   upload    1 MiB request bodies, read as they arrive, on 8 connections
#
# Each over HTTP/1.1 and HTTP/2, in the clear. Each server has one thread, as
# ES-Runtime's has, on a core of its own; oha has the upper half of the cores. A
# loop in Rust answers for both: what ES-Runtime's JavaScript would cost is not
# here, but its connection counting and URL building are, which with ours are the
# caller's. Every round runs both servers in a random order; the first round is
# dropped. Reported for the requests per second, and for the server's CPU time (user
# and system) per request, are each server's median round and the median over the
# rounds of ours divided by ES-Runtime's: ours is better over 1 for the first and
# under 1 for the second. The last column is where the middle half of the CPU
# ratios lie.
#
#   scripts/bench-server.sh [rounds]     (default 8, at least 2: about a minute)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../bench"
rounds="${1:-8}"
runtime=../../ES-Runtime
[ -d "$runtime" ] || { echo "bench-server.sh needs ES-Runtime beside this repository" >&2; exit 1; }
command -v oha >/dev/null || { echo "bench-server.sh needs oha: cargo install oha" >&2; exit 1; }

# ES-Runtime's own versions of what it uses.
[ -e Cargo.lock ] || cp "$runtime/Cargo.lock" Cargo.lock
cargo build --release

work="$(mktemp -d)"
servers=()
trap 'for pid in "${servers[@]}"; do kill "$pid"; done; rm -rf "$work"' EXIT
head -c 1048576 /dev/zero >"$work/upload"

cpus="$(nproc)"
half=$((cpus / 2))
port="${PORT:-18970}"
for name in es_runtime_server ours_server; do
    if (: >"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        echo "bench-server.sh: port $port is already in use" >&2
        exit 1
    fi
    taskset -c 0 "target/release/$name" "$port" &
    servers+=($!)
    for _ in $(seq 100); do
        (: >"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
        sleep 0.1
    done
    port=$((port + 1))
done

echo "otf-http $(git describe --always --dirty), ES-Runtime $(git -C "$runtime" describe --always --dirty)"
echo "$(rustc --version), $(oha --version), $cpus CPUs: one for the server, $((cpus - half)) for oha"
taskset -c "$half-$((cpus - 1))" python3 -I - "$rounds" "$work/upload" "$((port - 2))" "${servers[@]}" <<'PY'
import json, os, random, statistics, subprocess, sys

rounds, upload, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
SERVERS = {"ES-Runtime": (port, sys.argv[4]), "otf-http": (port + 1, sys.argv[5])}
TICK = os.sysconf("SC_CLK_TCK")
# name: (path, requests, oha's options); HTTP/1.1 has no streams.
WORK = {
    "get": ("/", 8000, ["-c", "1"]),
    "100x": ("/", 40000, ["-c", "100"]),
    "streams": ("/", 40000, ["-c", "1", "-p", "50"]),
    "download": ("/stream", 600, ["-c", "8"]),
    "upload": ("/", 600, ["-c", "8", "-m", "POST", "-D", upload]),
}


def cpu(pid):
    """The process's user and system time in seconds."""
    with open(f"/proc/{pid}/stat") as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def run(server, protocol, path, count, options):
    port, pid = SERVERS[server]
    before = cpu(pid)
    out = subprocess.run(
        ["oha", "--no-tui", "--output-format", "json", "--disable-compression", "-n", str(count),
         *options, *(["--http2"] if protocol == "h2" else []), f"http://127.0.0.1:{port}{path}"],
        check=True, capture_output=True, text=True,
    ).stdout
    spent = cpu(pid) - before
    report = json.loads(out)
    answered = report["statusCodeDistribution"]
    if answered != {"200": count}:
        sys.exit(f"{server} {protocol} {path}: {answered} {report['errorDistribution']}")
    return report["summary"]["requestsPerSec"], spent * 1e6 / count


CASES = [(p, name) for p in ("h1", "h2") for name in WORK if p == "h2" or name != "streams"]
taken = {}
for turn in range(rounds + 1):
    for protocol, name in CASES:
        for server in random.sample(list(SERVERS), len(SERVERS)):
            result = run(server, protocol, *WORK[name])
            if turn:
                taken.setdefault((protocol, name, server), []).append(result)

print(f"{'':12}{'requests/s':>22}{'ratio':>8}{'CPU us/request':>24}{'ratio':>8}{'middle half':>16}")
print(f"{'':12}{'ES-Runtime':>12}{'otf-http':>10}{'':8}{'ES-Runtime':>14}{'otf-http':>10}")
for protocol, name in CASES:
    theirs, ours = (list(zip(*taken[protocol, name, server])) for server in SERVERS)
    row = f"{protocol + ' ' + name:12}"
    for (them, us), widths, digits in zip(zip(theirs, ours), ((12, 10), (14, 10)), (0, 1)):
        ratios = [u / t for t, u in zip(them, us)]
        row += f"{statistics.median(them):{widths[0]}.{digits}f}{statistics.median(us):{widths[1]}.{digits}f}"
        row += f"{statistics.median(ratios):8.2f}"
    low, _, high = statistics.quantiles(ratios, n=4)
    print(f"{row}{f'{low:.2f} to {high:.2f}':>16}")
PY
