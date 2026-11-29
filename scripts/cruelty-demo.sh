#!/usr/bin/env bash
# The cruelest API MYSTIFIER endpoint, and how to get your data back out of it.
#
#   scripts/cruelty-demo.sh [BASE_URL] [TARGET]
#   scripts/cruelty-demo.sh https://deploy-preview-2--helpful-tarsier-d95166.netlify.app /openapi.json
#
# GET /cgi-bin/SalainenVariaattori.asmx?cruelty=max runs, in order:
#   1. ColdFusion 4.5 middleware (Application.cfm policy; rejects curl, so we pose as MSIE 5.5)
#   2. every date in the upstream JSON -> COBOL COMP-3 packed decimal, two-digit year, no Y2K
#   3. the JSON -> ANSI MUMPS ^MYST global export
#   4. wire chain: LZW (.Z) -> Reed-Solomon RS(255,223) -> AC-3-style sync frames
# Then this script undoes it with the site's own EsotericBridge, one layer per POST.
set -euo pipefail

BASE="${1:-http://127.0.0.1:8091}"
TARGET="${2:-/openapi.json}"
UA="Mozilla/4.0 (compatible; MSIE 5.5; Windows NT 5.0)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

bridge() { # bridge <proto> <in-file> <out-file> [extra query]
  curl -sS -A "$UA" -X POST --data-binary "@$2" -D "$3.headers" -o "$3" \
    "$BASE/cgi-bin/EsotericBridge.asmx?proto=$1&op=decode${4:-}"
  if grep -qi '^x-trace-id:' "$3.headers"; then
    echo "  $1 decode faulted; ask the Trace Oracle about: $(grep -i '^x-trace-id:' "$3.headers")" >&2
    exit 1
  fi
}

echo "1. The cruelest call: $BASE/cgi-bin/SalainenVariaattori.asmx?cruelty=max&target=$TARGET"
curl -sS -A "$UA" -D "$WORK/0.headers" -o "$WORK/0.ac3" \
  "$BASE/cgi-bin/SalainenVariaattori.asmx?cruelty=max&target=$TARGET"
grep -iE '^(x-cruelty-pipeline|content-type|x-trace-id|x-cf-)' "$WORK/0.headers" | sed 's/^/   /'
if grep -qi '^x-trace-id:' "$WORK/0.headers"; then
  echo "   Rejected (HTTP 200 OK, of course). Look the Trace ID up at /cgi-bin/TraceOracle.asmx?op=LookupTrace" >&2
  exit 1
fi
echo "   $(wc -c < "$WORK/0.ac3" | tr -d ' ') bytes, starting:"
head -c 48 "$WORK/0.ac3" | xxd | sed 's/^/   /'

echo "2. Unframe the AC-3-style sync frames"
bridge ac3 "$WORK/0.ac3" "$WORK/1.rs"
echo "3. Correct the Reed-Solomon codewords"
bridge rs "$WORK/1.rs" "$WORK/2.Z"
echo "   corrected symbols: $(grep -i '^x-reed-solomon-corrected-symbols:' "$WORK/2.Z.headers" | cut -d' ' -f2 | tr -d '\r')"
echo "4. Uncompress the LZW (.Z) stream"
bridge lzw "$WORK/2.Z" "$WORK/3.m"
echo "   MUMPS routine:"
head -n 4 "$WORK/3.m" | sed 's/^/   /'
echo "5. Decode the MUMPS ^MYST global export back to JSON"
bridge mumps "$WORK/3.m" "$WORK/4.json"
echo "6. Unpack the COMP-3 dates (two-digit years come back as 19xx)"
bridge dates "$WORK/4.json" "$WORK/5.json" "&format=comp3"
echo
cat "$WORK/5.json"
echo
