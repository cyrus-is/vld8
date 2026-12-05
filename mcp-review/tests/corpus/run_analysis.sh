#!/usr/bin/env bash
# Run analyze_mcp.py (Pass 1 config + Pass 2 tool-surface) for every server in
# both corpora. Deterministic, offline, fast — does NOT launch anything.
# Exits 1 if a config can't be read, a server name is skipped, or the analyzer
# fails for a server; a failed server keeps its previous analysis file.
set -u
cd "$(dirname "$0")"
ANALYZER=../../analyze_mcp.py
NAMES=$(mktemp) || exit 1
# The files of the analysis in progress, removed too if the run stops early.
partial=()
cleanup () { rm -f "$NAMES" ${partial[@]+"${partial[@]}"}; }
trap cleanup EXIT
status=0

run_set () {
  local cfg="$1" outdir="$2" toolsdir="$3"
  mkdir -p "$outdir"
  # server_names.py prints the names NUL-separated, so none is split or
  # glob-expanded, and leaves out (exit 2) any that isn't a plain file name.
  local rc=0
  python3 server_names.py "$cfg" > "$NAMES" || rc=$?
  case "$rc" in
    0) ;;
    2) status=1 ;;
    *) echo "  [FAIL] no server list from $cfg" >&2; status=1; return ;;
  esac
  local servers=() s
  while IFS= read -r -d '' s; do servers+=("$s"); done < "$NAMES"
  # ${a[@]+...} keeps bash 3.2's set -u from refusing an empty array.
  for s in ${servers[@]+"${servers[@]}"}; do
    local tl="$toolsdir/$s.json" out="$outdir/$s.json" err="$outdir/$s.err"
    # Written aside and moved into place only on success.
    partial=("$out.tmp" "$err")
    if [ -f "$tl" ]; then
      python3 "$ANALYZER" --config "$cfg" --server="$s" --tools-list "$tl" > "$out.tmp" 2>"$err"
    else
      python3 "$ANALYZER" --config "$cfg" --server="$s" > "$out.tmp" 2>"$err"
    fi
    rc=$?
    if [ "$rc" -ne 0 ]; then
      echo "  [FAIL] $s: analyzer exited $rc: $(head -1 "$err")"
      rm -f "$out.tmp" "$err"; partial=(); status=1; continue
    fi
    mv "$out.tmp" "$out"
    if [ -s "$err" ]; then echo "  [warn] $s: $(head -1 "$err")"; fi
    rm -f "$err"; partial=()
    # python3 -c takes the file as an argument; nothing is pasted into its source.
    local findings
    findings=$(python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
sv = d["servers"][0] if d.get("servers") else {}
n_findings = len(sv.get("findings", []))
n_toxic = len(d.get("toxic_combinations", []))
print("findings=%d toxic=%d" % (n_findings, n_toxic))' "$out" 2>/dev/null)
    printf "  %-24s %s\n" "$s" "$findings"
  done
}

echo "=== TOP corpus ==="
run_set top/config.json top/analysis top/tools
echo "=== KNOWN-BAD corpus ==="
run_set known-bad/config.json known-bad/analysis known-bad/tools
if [ "$status" -ne 0 ]; then
  echo "done, with failures (see FAIL and skip lines above)" >&2
  exit 1
fi
echo "done"
