#!/usr/bin/env bash
# Run every fuzz target briefly: a regression gate, not a discovery campaign.
# `-max_total_time` bounds each run; any crash fails it, and so does a target
# of whose inputs under 20% reached what it tests (each target says what that
# is). fuzz/seeds/<target> seeds each target; new inputs go to the ignored
# fuzz/corpus. Needs cargo-fuzz and a nightly toolchain.
#
#   scripts/fuzz.sh [seconds-per-target [target…]]   (default 30, all)
#
# `JOBS` targets run at a time, by default half as many as there are CPUs.
#
# `--target` is the nightly toolchain's host, passed explicitly: cargo-fuzz
# otherwise defaults to the triple it was itself built for, and a prebuilt
# cargo-fuzz (as CI installs) is static musl, which the address sanitizer
# refuses.
set -euo pipefail

seconds="${1:-30}"
shift || true
jobs="${JOBS:-$((($(nproc) + 1) / 2))}"
host="$(rustc +nightly -vV | sed -n 's/^host: //p')"
cd "$(dirname "${BASH_SOURCE[0]}")/../fuzz"

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
    for file in fuzz_targets/*.rs; do
        targets+=("$(basename "$file" .rs)")
    done
fi

cargo +nightly fuzz build --target "$host"

run() {
    local name="$1" log="target/logs/$1.log" status=0 reach percent
    mkdir -p target/logs "corpus/$name" "artifacts/$name"
    "target/$HOST/release/$name" -artifact_prefix="artifacts/$name/" \
        -max_total_time="$SECONDS_EACH" -rss_limit_mb=2048 -max_len=4096 -len_control=0 \
        "corpus/$name" "seeds/$name" >"$log" 2>&1 || status=$?
    if [ "$status" -ne 0 ]; then
        tail -n 60 "$log"
        echo "FAIL $name: exit $status; the whole log is fuzz/$log"
        return 1
    fi
    reach="$(sed -n 's/^reach: //p' "$log" | tail -n 1)"
    percent="${reach##*, }"
    percent="${percent%\%}"
    if [ -z "$reach" ] || [ "$percent" -lt 20 ]; then
        echo "FAIL $name: only ${reach:-no inputs} reached what it tests; 20% must"
        return 1
    fi
    echo "ok   $name: $reach reached what it tests"
}
export -f run
export HOST="$host" SECONDS_EACH="$seconds"
printf '%s\n' "${targets[@]}" | xargs -P "$jobs" -I{} bash -c 'run "$1"' _ {}
