#!/usr/bin/env bash
# Deterministic analysis (config + tool-surface passes) over the top-100 config.
# Offline, fast, launches nothing. Servers whose tool surface failed to capture
# are analyzed config-only (data rating -> UNKNOWN, provenance posture intact).
# Exits 1 if the config can't be read, a server name is skipped, or the
# analyzer fails for a server; a failed server keeps its previous analysis file.
set -u
cd "$(dirname "$0")"                 # corpus/top100
ANALYZER=../../../analyze_mcp.py     # mcp-review/analyze_mcp.py
CONFIG=config.json
TOOLS=tools
OUT=analysis
mkdir -p "$OUT"
NAMES=$(mktemp) || exit 1
# The files of the analysis in progress, removed too if the run stops early.
partial=()
cleanup () { rm -f "$NAMES" ${partial[@]+"${partial[@]}"}; }
trap cleanup EXIT

# server_names.py prints the names NUL-separated, so none is split or
# glob-expanded, and leaves out (exit 2) any that isn't a plain file name.
names_rc=0
python3 ../server_names.py "$CONFIG" > "$NAMES" || names_rc=$?
case "$names_rc" in
  0|2) ;;
  *) echo "error: no server list from $CONFIG" >&2; exit 1 ;;
esac
servers=()
while IFS= read -r -d '' s; do servers+=("$s"); done < "$NAMES"
ok=0; n=0; failed=0
# ${a[@]+...} keeps bash 3.2's set -u from refusing an empty array.
for s in ${servers[@]+"${servers[@]}"}; do
  n=$((n+1))
  tl="$TOOLS/$s.json"
  has_surface=0
  # python3 -c takes the file as an argument; nothing is pasted into its source.
  # The analysis is written aside and moved into place only on success.
  partial=("$OUT/$s.json.tmp" "$OUT/$s.err")
  if [ -s "$tl" ] && python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    sys.exit(0 if json.load(fh).get("tools") else 1)' "$tl" 2>/dev/null; then
    has_surface=1
    python3 "$ANALYZER" --config "$CONFIG" --server="$s" --tools-list "$tl" > "$OUT/$s.json.tmp" 2>"$OUT/$s.err"
  else
    python3 "$ANALYZER" --config "$CONFIG" --server="$s" > "$OUT/$s.json.tmp" 2>"$OUT/$s.err"
  fi
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "  [FAIL] $s: analyzer exited $rc: $(head -1 "$OUT/$s.err")"
    rm -f "$OUT/$s.json.tmp" "$OUT/$s.err"; partial=(); failed=$((failed+1)); continue
  fi
  mv "$OUT/$s.json.tmp" "$OUT/$s.json"
  if [ -s "$OUT/$s.err" ]; then echo "  [warn] $s: $(head -1 "$OUT/$s.err")"; fi
  rm -f "$OUT/$s.err"; partial=()
  [ "$has_surface" = 1 ] && ok=$((ok+1))
done
echo "analyzed $((n-failed)) of $n servers ($ok with captured tool surface) -> $OUT/"
if [ "$failed" -ne 0 ] || [ "$names_rc" -ne 0 ]; then
  echo "done, with failures (see FAIL and skip lines above)" >&2
  exit 1
fi
