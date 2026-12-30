#!/usr/bin/env bash
# Fails if the generated HPACK sources (static table, Huffman code, Appendix C
# vectors) are not what scripts/gen-hpack-tables.py makes of the RFC's text.
# The files are regenerated in place, so `git diff` shows any difference.
#
#   scripts/check-hpack-tables.sh [rfc7541.txt]   (default: downloaded)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
rfc="${1:-}"
if [ -z "$rfc" ]; then
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    rfc="$tmp/rfc7541.txt"
    curl -sfL https://www.rfc-editor.org/rfc/rfc7541.txt -o "$rfc"
fi
src=crates/otf-http-proto/src/hpack
before="$(cat "$src/tables.rs" "$src/rfc_vectors.rs" | sha256sum)"
python3 -I scripts/gen-hpack-tables.py "$rfc"
rustfmt --edition 2024 "$src/tables.rs" "$src/rfc_vectors.rs"
if [ "$(cat "$src/tables.rs" "$src/rfc_vectors.rs" | sha256sum)" != "$before" ]; then
    echo "FAIL: $src was not what the RFC's text gives; see git diff" >&2
    exit 1
fi
echo "ok: the committed tables and vectors match RFC 7541"
