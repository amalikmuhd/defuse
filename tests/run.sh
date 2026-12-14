#!/usr/bin/env bash
# Defuse self-tests. Fixtures are inert: they match the signatures but contain no executable logic.
# NODE can point at any Node runtime (default: node).
set -u
cd "$(dirname "$0")/.."
NODE=${NODE:-node}
SCAN=plugins/defuse/skills/defuse/scripts/scan-tree.mjs
fail=0
pass() { printf '  ok   %s\n' "$1"; }
bad()  { printf '  FAIL %s\n' "$1"; fail=1; }

echo "scanner: infected fixtures"
out=$($NODE $SCAN tests/fixtures/infected --json --min medium); code=$?
[ $code -eq 1 ] && pass "exit code 1 on findings" || bad "exit code was $code"
for id in DD-GLOBAL-O DD-STRTABLE DD-GLOBAL-I GEN-WS-TAIL GEN-GLOBAL-REQUIRE GEN-CHAIN-RPC GEN-CHILD-PROC GEN-CREATE-REQUIRE PKG-INSTALL-SCRIPT; do
  grep -q "\"id\": \"$id\"" <<<"$out" && pass "detects $id" || bad "missed $id"
done
grep -q 'postcss.config.mjs' <<<"$out" && grep -q 'jest.config.js' <<<"$out" && pass "reports file names" || bad "file names missing"
lines=$(grep -o '"excerpt": "[^"]*"' <<<"$out" | awk '{ if (length($0) > 260) print }' | wc -l | tr -d ' ')
[ "$lines" = 0 ] && pass "excerpts are truncated" || bad "$lines excerpt(s) too long"

echo "scanner: clean fixtures"
out=$($NODE $SCAN tests/fixtures/clean --json --min medium); code=$?
[ $code -eq 0 ] && pass "no findings, exit 0 (minified vendor allowed, husky postinstall allowed)" || { bad "false positives (exit $code)"; echo "$out"; }

echo "scanner: severity filter"
$NODE $SCAN tests/fixtures/infected --min critical >/dev/null; [ $? -eq 1 ] && pass "--min critical still flags family" || bad "--min critical"

echo "scanner: never follows symlinks out of the tree"
tmp=$(mktemp -d); ln -s "$PWD/tests/fixtures/infected" "$tmp/link"
$NODE $SCAN "$tmp" >/dev/null; [ $? -eq 0 ] && pass "symlinked dir ignored" || bad "followed symlink"
rm -rf "$tmp"

echo "shell scripts: syntax"
for s in plugins/defuse/skills/defuse/scripts/*.sh plugins/defuse/templates/hooks/*; do
  [ -f "$s" ] || continue
  bash -n "$s" && pass "bash -n $(basename "$s")" || bad "syntax $(basename "$s")"
done

echo "json: valid"
for j in .claude-plugin/marketplace.json plugins/defuse/.claude-plugin/plugin.json plugins/defuse/skills/defuse/signatures.json; do
  $NODE -e "JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'))" "$j" && pass "$j" || bad "$j"
done

echo "integrations: point at the real playbook"
target="plugins/defuse/skills/defuse/SKILL.md"
[ -f "$target" ] && pass "$target exists" || bad "$target missing"
for f in integrations/cursor/defuse.mdc integrations/agents/AGENTS.defuse.md; do
  [ -f "$f" ] && grep -q "~/.defuse/$target" "$f" && pass "$f -> ~/.defuse/$target" || bad "$f missing or wrong path"
done
head -1 integrations/cursor/defuse.mdc | grep -qx -- '---' && grep -q '^alwaysApply: false' integrations/cursor/defuse.mdc && pass "cursor rule frontmatter" || bad "cursor rule frontmatter"

[ $fail -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit $fail
