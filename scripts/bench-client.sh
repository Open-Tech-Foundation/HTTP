#!/usr/bin/env bash
# Our client against ES-Runtime's, with the same requests to the same server,
# which is Node's own. Needs ../ES-Runtime, node, openssl and python3; the first
# build takes a few minutes and downloads V8, which ES-Runtime's client crate
# brings with it.
#
#   get     small GETs, one after another     the cost of one exchange
#   100x    small GETs, 100 at a time         parallel connections, or streams
#   gzip    1 MiB of text, compressed         decoding
#   upload  streamed 4 MiB POSTs, in turn     request bodies
#
# Each over HTTP/1.1 in the clear and HTTP/2 over TLS. Server and clients have
# separate halves of the cores. Every round runs both clients in a random order;
# the first round is dropped. Reported for the wall time, and for the client's CPU
# time (user and system) per request, are each client's best round and the median
# over the rounds of ours divided by ES-Runtime's: under 1, ours took less. Runs
# of one round are seconds apart, so what else the machine does cancels out of
# that ratio. The server is slower than either client, so the CPU time says more
# about them than the wall time; its last column is where the middle half of the
# ratios lie.
#
#   scripts/bench-client.sh [rounds]     (default 15, at least 2)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../bench"
rounds="${1:-15}"
runtime=../../ES-Runtime
[ -d "$runtime" ] || { echo "bench-client.sh needs ES-Runtime beside this repository" >&2; exit 1; }

# ES-Runtime's own versions of what it uses.
[ -e Cargo.lock ] || cp "$runtime/Cargo.lock" Cargo.lock
cargo build --release

work="$(mktemp -d)"
server=""
trap '[ -z "$server" ] || kill "$server"; rm -rf "$work"' EXIT
ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
openssl req -x509 "${ec[@]}" -days 1 -subj /CN=bench-ca \
    -keyout "$work/ca-key.pem" -out "$work/ca.pem" 2>/dev/null
openssl req "${ec[@]}" -subj /CN=localhost \
    -keyout "$work/key.pem" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n' >"$work/ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca-key.pem" \
    -CAcreateserial -days 1 -extfile "$work/ext" -out "$work/cert.pem" 2>/dev/null

cpus="$(nproc)"
half=$((cpus / 2))
h1="${PORT:-18960}"
h2=$((h1 + 1))
taskset -c "0-$((half - 1))" node server.mjs "$h1" "$h2" "$work/cert.pem" "$work/key.pem" &
server=$!
for port in "$h1" "$h2"; do
    for _ in $(seq 100); do
        (: >"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
        sleep 0.1
    done
done
kill -0 "$server"

echo "otf-http $(git describe --always --dirty), ES-Runtime $(git -C "$runtime" describe --always --dirty)"
echo "$(rustc --version), node $(node --version), $cpus CPUs: $half for each side"
taskset -c "$half-$((cpus - 1))" python3 -I - "$rounds" "$work/ca.pem" "$h1" "$h2" <<'PY'
import random, statistics, subprocess, sys
from resource import RUSAGE_CHILDREN, getrusage

rounds, ca, h1, h2 = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
CLIENTS = {"ES-Runtime": "es_runtime", "otf-http": "ours"}
# name: (workload, at a time, requests)
WORK = {"get": ("get", 1, 4000), "100x": ("get", 100, 20000), "gzip": ("gzip", 1, 150), "upload": ("upload", 1, 200)}


def run(binary, protocol, port, workload, width, count):
    before = getrusage(RUSAGE_CHILDREN)
    out = subprocess.run(
        [f"target/release/{binary}", protocol, port, ca, workload, str(width), str(count)],
        check=True, capture_output=True, text=True,
    ).stdout
    after = getrusage(RUSAGE_CHILDREN)
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    return float(out.strip().removeprefix("MS=")), cpu * 1e6 / count


taken = {}
for turn in range(rounds + 1):
    for protocol, port in (("h1", h1), ("h2", h2)):
        for name, work in WORK.items():
            for client in random.sample(list(CLIENTS), len(CLIENTS)):
                result = run(CLIENTS[client], protocol, port, *work)
                if turn:
                    taken.setdefault((protocol, name, client), []).append(result)

print(f"{'':12}{'wall ms':>22}{'ratio':>8}{'CPU us/request':>24}{'ratio':>8}{'middle half':>16}")
print(f"{'':12}{'ES-Runtime':>12}{'otf-http':>10}{'':8}{'ES-Runtime':>14}{'otf-http':>10}")
for protocol in ("h1", "h2"):
    for name in WORK:
        theirs, ours = (list(zip(*taken[protocol, name, client])) for client in CLIENTS)
        row = f"{protocol + ' ' + name:12}"
        for (them, us), widths, digits in zip(zip(theirs, ours), ((12, 10), (14, 10)), (0, 1)):
            ratios = [u / t for t, u in zip(them, us)]
            row += f"{min(them):{widths[0]}.{digits}f}{min(us):{widths[1]}.{digits}f}"
            row += f"{statistics.median(ratios):8.2f}"
        low, _, high = statistics.quantiles(ratios, n=4)
        print(f"{row}{f'{low:.2f} to {high:.2f}':>16}")
PY
