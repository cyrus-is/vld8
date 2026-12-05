#!/usr/bin/env bash
# Run analyze_mcp.py (Pass 1 config + Pass 2 tool-surface) for every server in
# both corpora. Deterministic, offline, fast — does NOT launch anything.
set -u
cd "$(dirname "$0")"
ANALYZER=../../analyze_mcp.py

run_set () {
  local cfg="$1" outdir="$2" toolsdir="$3"
  mkdir -p "$outdir"
  # Each python3 -c takes its file as an argument; nothing is pasted into its source.
  # Names arrive NUL-separated into an array, so none is split or glob-expanded.
  local servers=() s
  while IFS= read -r -d '' s; do servers+=("$s"); done < <(python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    for name in json.load(fh)["mcpServers"]:
        sys.stdout.write(name + "\0")' "$cfg")
  # ${a[@]+...} keeps bash 3.2's set -u from refusing an empty array.
  for s in ${servers[@]+"${servers[@]}"}; do
    local tl="$toolsdir/$s.json"
    if [ -f "$tl" ]; then
      python3 "$ANALYZER" --config "$cfg" --server="$s" --tools-list "$tl" > "$outdir/$s.json" 2>"$outdir/$s.err"
    else
      python3 "$ANALYZER" --config "$cfg" --server="$s" > "$outdir/$s.json" 2>"$outdir/$s.err"
    fi
    if [ -s "$outdir/$s.err" ]; then echo "  [warn] $s: $(head -1 "$outdir/$s.err")"; fi
    rm -f "$outdir/$s.err"
    local findings
    findings=$(python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
sv = d["servers"][0] if d.get("servers") else {}
n_findings = len(sv.get("findings", []))
n_toxic = len(d.get("toxic_combinations", []))
print("findings=%d toxic=%d" % (n_findings, n_toxic))' "$outdir/$s.json" 2>/dev/null)
    printf "  %-24s %s\n" "$s" "$findings"
  done
}

echo "=== TOP corpus ==="
run_set top/config.json top/analysis top/tools
echo "=== KNOWN-BAD corpus ==="
run_set known-bad/config.json known-bad/analysis known-bad/tools
echo "done"
