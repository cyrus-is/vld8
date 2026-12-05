#!/usr/bin/env bash
# Run the agentic Pass-4 validator (suppress-only FP sweep, haiku) over every
# captured analysis, in parallel. Config-only analyses (no tool surface) are
# copied through unchanged — there are no capability/data claims to validate.
# Output -> analysis_validated/<slug>.json (carries validation.validated_out).
# Exits 1 if analysis/ has no analyses, a copy-through fails, or a validation
# fails.
set -u
cd "$(dirname "$0")"
# Absolute, from this script's own directory (mcp-review/tests/corpus/top100/),
# so it doesn't depend on where the script is run from.
VALIDATOR="$(pwd)/../../../validate_findings.py"
SRC=analysis
DST=analysis_validated
MODEL="${MODEL:-haiku}"
PAR="${PAR:-6}"
mkdir -p "$DST"

# Each helper takes its file as an argument; nothing is pasted into Python source.
has_surface() {  # exit 0 if analysis $1 assessed a tool surface
  python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
sys.exit(0 if d.get("data_profile", {}).get("surface_assessed") else 1)' "$1" 2>/dev/null
}
validated() {  # exit 0 if $1 already carries a validation block
  python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
sys.exit(0 if d.get("validation") else 1)' "$1" 2>/dev/null
}
validate_one() {  # validate slug $1 unless it's already done; non-zero on failure
  local s="$1" out="$DST/$1.json"
  if [ -s "$out" ] && validated "$out"; then
    echo "  skip $s (already validated)"; return 0
  fi
  echo "  validating $s ..."
  if python3 "$VALIDATOR" --analysis "$SRC/$s.json" --run --model "$MODEL" --out "$out" >/dev/null 2>&1; then
    echo "  done $s"
  else
    echo "  FAIL $s"; return 1
  fi
}

# nullglob, so no analyses means an empty list rather than the literal pattern.
shopt -s nullglob
analyses=("$SRC"/*.json)
shopt -u nullglob
if [ "${#analyses[@]}" -eq 0 ]; then
  echo "no analyses in $SRC/; run run_analysis_top100.sh first" >&2
  exit 1
fi

# Partition: captured (has tool surface) vs config-only.
status=0
captured=(); configonly=()
for f in "${analyses[@]}"; do
  s=$(basename "$f" .json)
  if has_surface "$f"; then
    captured+=("$s")
  else
    configonly+=("$s")
    if ! cp "$f" "$DST/$s.json"; then
      echo "  FAIL $s (copy-through)"; status=1
    fi
  fi
done
echo "captured=${#captured[@]} config-only=${#configonly[@]} (copied through)"

# NUL-separated, so xargs passes each slug through untouched (no quote or
# backslash parsing, no blank stripping), and as an argument to validate_one,
# not as part of a script. xargs exits non-zero if any validation failed or it
# stopped early. The length check keeps bash 3.2's set -u from refusing to
# expand an empty array.
export -f validated validate_one
export VALIDATOR SRC DST MODEL
if [ "${#captured[@]}" -gt 0 ]; then
  printf '%s\0' "${captured[@]}" | xargs -0 -n 1 -P "$PAR" bash -c 'validate_one "$1"' _ || status=1
fi
ls "$DST" | wc -l
if [ "$status" -ne 0 ]; then
  echo "=== validation FAILED for at least one server (see FAIL or xargs messages above) -> $DST/ ===" >&2
  exit 1
fi
echo "=== validation complete -> $DST/ ==="
