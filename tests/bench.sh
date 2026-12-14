#!/usr/bin/env bash
# Scanner benchmark: a generated tree of 50,000 files (40k code, 10k other). Target: under 10 s.
# NODE can point at any Node runtime (default: node).
set -u
cd "$(dirname "$0")/.." || exit 2
NODE=${NODE:-node}
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
line='export const value = { a: 1, b: [1, 2, 3], c: "some ordinary source text" };'
for d in $(seq 1 100); do
  mkdir -p "$t/pkg$d/src" "$t/pkg$d/assets"
  for f in $(seq 1 400); do printf '%s\n%s\n%s\n' "$line" "$line" "$line" > "$t/pkg$d/src/m$f.js"; done
  for f in $(seq 1 100); do printf 'binary-ish data %s\n' "$f" > "$t/pkg$d/assets/a$f.png"; done
done
start=$(date +%s)
$NODE plugins/defuse/skills/defuse/scripts/scan-tree.mjs "$t" | head -1
secs=$(( $(date +%s) - start ))
echo "bench: ${secs}s for 50,000 files (target < 10s)"
[ "$secs" -lt 10 ]
