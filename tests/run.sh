#!/usr/bin/env bash
# Defuse self-tests. Fixtures are inert: they match the signatures but contain no executable logic.
# NODE can point at any Node runtime (default: node).
set -u
cd "$(dirname "$0")/.." || exit 2
NODE=${NODE:-node}
SCAN="plugins/defuse/skills/defuse/scripts/scan-tree.mjs --scan-samples"  # tests check detection on the inert samples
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

echo "scanner: evasion attempts"
ev=$(mktemp -d)
# Unicode no-break spaces instead of spaces
{ printf 'export default config;'; i=0; while [ $i -lt 250 ]; do printf '\302\240'; i=$((i+1)); done; printf "global.o='8-0000';// INERT-DEFUSE-FIXTURE\n"; } > "$ev/postcss.config.js"
$NODE $SCAN "$ev/postcss.config.js" --json | grep -q '"id": "GEN-WS-TAIL"' && pass "Unicode-space padding detected" || bad "Unicode-space padding missed"
# Trojan Source bidi controls
printf 'const isAdmin = false; /* \342\200\256 } \342\201\246 if (isAdmin) */\n' > "$ev/auth.js"
$NODE $SCAN "$ev/auth.js" --json --min medium | grep -q '"id": "GEN-BIDI"' && pass "bidi control characters detected" || bad "bidi missed"
# A 70 MiB config with the payload at the very end must not be skipped
mkdir -p "$ev/big"; { printf 'export default config;\n'; head -c 73400320 /dev/zero | tr '\0' '\n'; printf "global.o='8-0000';// INERT-DEFUSE-FIXTURE\n"; } > "$ev/big/jest.config.js"
out=$($NODE $SCAN "$ev/big" --json --min critical)
grep -q '"id": "DD-GLOBAL-O"' <<<"$out" && pass "payload at the end of a 70 MiB file detected" || bad "payload in huge file missed"
grep -q 'only the first and last' <<<"$out" && pass "huge file reported as partially scanned" || bad "partial scan not reported"
rm "$ev/big/jest.config.js"; mkdir -p "$ev/big2"; head -c 70000000 /dev/zero | tr '\0' 'a' > "$ev/big2/notes.js"
$NODE $SCAN "$ev/big2" >/dev/null; c1=$?; $NODE $SCAN "$ev/big2" --strict >/dev/null; c2=$?
[ $c1 -eq 0 ] && [ $c2 -eq 1 ] && pass "--strict fails on files not fully scanned" || bad "--strict exit codes $c1/$c2"
rm -rf "$ev/big2"
# Regex blow-up: a 5 MB line of spaces with nothing after it must finish quickly
mkdir -p "$ev/redos"; { printf 'export default config;'; head -c 5000000 /dev/zero | tr '\0' ' '; printf '\n'; } > "$ev/redos/eslint.config.js"
t0=$(date +%s); $NODE $SCAN "$ev/redos" >/dev/null; t1=$(date +%s)
[ $((t1 - t0)) -le 2 ] && pass "5 MB whitespace line scanned in $((t1 - t0))s" || bad "5 MB whitespace line took $((t1 - t0))s"
# A tampered signatures file (no family patterns) must be refused, not report clean
printf '{"version":"x","configFile":"x","patterns":[]}' > "$ev/empty-sigs.json"
$NODE $SCAN tests/fixtures/infected --signatures "$ev/empty-sigs.json" >/dev/null 2>&1; [ $? -eq 2 ] && pass "signatures without family patterns refused" || bad "empty signatures accepted"
rm -rf "$ev"

echo "scanner: git history mode"
gh_tmp=$(mktemp -d)
( cd "$gh_tmp" && git init -q && git config user.email t@example.com && git config user.name t \
  && printf 'export default {};\n' > postcss.config.mjs && git add . && git commit -qm clean \
  && cp "$OLDPWD/tests/fixtures/infected/postcss.config.mjs" . && git stash -q )
$NODE $SCAN "$gh_tmp" --min critical >/dev/null; [ $? -eq 0 ] && pass "working tree is clean after stash" || bad "working tree not clean"
$NODE $SCAN "$gh_tmp" --git-history --json --min critical | grep -q '"id": "DD-GLOBAL-O"' && pass "payload only in a stash is found with --git-history" || bad "history mode missed stashed payload"
rm -rf "$gh_tmp"

echo "scanner: which branches are still infected"
tt=$(mktemp -d)
( cd "$tt" && git init -q -b main && git config user.email t@example.com && git config user.name t \
  && printf 'export default {};\n' > postcss.config.mjs && git add . && git commit -qm clean \
  && git checkout -qb fixed && cp "$OLDPWD/tests/fixtures/infected/postcss.config.mjs" . && git commit -qam infect \
  && printf 'export default {};\n' > postcss.config.mjs && git commit -qam fix \
  && git checkout -qb still-bad main && cp "$OLDPWD/tests/fixtures/infected/postcss.config.mjs" sub.postcss.config.mjs \
  && git add . && git commit -qm infect2 && git checkout -q main )
out=$($NODE $SCAN "$tt" --git-history --min critical --json)
grep -q '"ref": "heads/still-bad"' <<<"$out" && pass "infected branch tip reported" || bad "infected tip missed"
grep -q '"ref": "heads/fixed"' <<<"$out" && bad "fixed branch reported as infected" || pass "branch fixed on top is not reported"
$NODE $SCAN "$tt" --git-history --tips-only --min critical >/dev/null; [ $? -eq 1 ] && pass "--tips-only fails while a tip is infected" || bad "--tips-only exit code"
( cd "$tt" && git branch -qD still-bad && git stash list >/dev/null )
$NODE $SCAN "$tt" --git-history --tips-only --min critical >/dev/null; [ $? -eq 0 ] && pass "--tips-only passes when only old history is infected" || bad "--tips-only flagged history-only"
rm -rf "$tt"

echo "scanner: SARIF"
sf=$(mktemp); $NODE $SCAN tests/fixtures/infected --sarif "$sf" >/dev/null
grep -q '"version": "2.1.0"' "$sf" && grep -q '"ruleId": "DD-GLOBAL-O"' "$sf" && grep -q '"startLine"' "$sf" && pass "SARIF 2.1.0 with rule ids and lines" || bad "SARIF output"
rm -f "$sf"

echo "scanner: whole-home options"
RAW=plugins/defuse/skills/defuse/scripts/scan-tree.mjs   # without --scan-samples
ht=$(mktemp -d); mkdir -p "$ht/proj" "$ht/Library/x"
cp tests/fixtures/infected/postcss.config.mjs "$ht/Library/x/"; printf 'export default {};\n' > "$ht/proj/postcss.config.mjs"; git init -q "$ht/proj"
$NODE $SCAN "$ht" --exclude "$ht/Library" --repos-out "$ht/repos.txt" >/dev/null; [ $? -eq 0 ] && pass "--exclude skips a folder" || bad "--exclude did not skip"
grep -qx "$ht/proj" "$ht/repos.txt" && pass "--repos-out lists git clones" || bad "--repos-out missing clone"
rm -rf "$ht"
out=$($NODE $RAW tests/fixtures/infected --min medium); c=$?
[ $c -eq 0 ] && grep -q 'known Defuse test sample' <<<"$out" && pass "Defuse's own inert samples are skipped by exact hash" || bad "own samples reported (exit $c)"
st=$(mktemp -d); { cat tests/fixtures/infected/postcss.config.mjs; printf '//x\n'; } > "$st/postcss.config.mjs"
$NODE $RAW "$st" --min critical >/dev/null; [ $? -eq 1 ] && pass "a modified copy of a sample is still detected" || bad "modified sample skipped"
rm -rf "$st"
missing=""
for f in tests/fixtures/infected/* plugins/defuse/skills/defuse/evals/*/files/*/*; do
  case $f in *.js|*.mjs|*.cjs|*.ts|*package.json) ;; *) continue;; esac
  h=$(shasum -a 256 "$f" 2>/dev/null | cut -d' ' -f1 || sha256sum "$f" | cut -d' ' -f1)
  grep -q "\"$h\"" plugins/defuse/skills/defuse/signatures.json || missing="$missing $f"
done
[ -z "$missing" ] && pass "every inert sample is listed in signatures.json" || bad "samples not listed:$missing"

echo "redaction"
RD=plugins/defuse/skills/defuse/scripts/redact.sh
fake=$(printf '%s\n' 'git clone https://ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE@github.com/a/b' \
  'AWS_SECRET_ACCESS_KEY=fakesecretvalue npm run deploy' 'aws_access_key_id AKIAFAKEFAKEFAKEFAKE' \
  'curl -H "Authorization: Bearer fakebearer" https://x' 'deploy --api-key fakeapikey' 'git clone https://bob:fakepass@x.com/r')
red=$(bash "$RD" <<<"$fake")
leak=$(grep -oE 'FAKEFAKE|fakesecretvalue|AKIAFAKE|fakebearer|fakeapikey|fakepass' <<<"$red" | tr '\n' ' ')
[ -z "$leak" ] && pass "secrets masked" || bad "redaction leaked: $leak"
plain='npm install && npm run dev -- --port 3000'
[ "$(bash "$RD" <<<"$plain")" = "$plain" ] && pass "ordinary lines unchanged" || bad "redaction changed an ordinary line"

echo "machine check (read-only)"
MC=plugins/defuse/skills/defuse/scripts/machine-check.sh
mc=$(bash "$MC" 2>/dev/null); [ $? -eq 0 ] && pass "machine-check.sh exits 0" || bad "machine-check.sh failed"
for k in os arch ram_gb key_store disk_encryption firewall remote_login admin_user backup containers node_supported npm_ignore_scripts commit_signing ssh_key gh_broad_scopes env_files; do
  grep -q "^$k=" <<<"$mc" && pass "reports $k" || bad "missing $k"
done
grep -qE 'ghp_|gho_|github_pat_|-----BEGIN|AKIA[0-9A-Z]{12}' <<<"$mc" && bad "machine-check printed something secret-looking" || pass "no secrets in output"
keys=$(cut -d= -f1 <<<"$mc")
psk=$(grep -oE '(^|[;{] *)kv [a-z_]+' plugins/defuse/skills/defuse/scripts/machine-check.ps1 | grep -oE '[a-z_]+$' | sort -u)
[ "$(sort -u <<<"$keys")" = "$psk" ] && pass "Windows check reports the same keys" || bad "machine-check.ps1 keys differ"
unknown_refs=""
for k in $(awk -F'|' '/^\| [a-z]/ {print $3}' plugins/defuse/skills/defuse/references/recommendations.md | grep -oE '`[a-z_]+(=|`| )' | tr -d '`= ' | grep -vxE 'none|unknown|default|on|off|yes|no' | sort -u); do
  grep -qx "$k" <<<"$keys" || unknown_refs="$unknown_refs $k"
done
[ -z "$unknown_refs" ] && pass "every rule condition uses a real fact key" || bad "rules use unknown keys:$unknown_refs"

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
  # shellcheck disable=SC2088 # a literal "~/.defuse" path is what the files must contain
  [ -f "$f" ] && grep -qF "~/.defuse/$target" "$f" && pass "$f -> ~/.defuse/$target" || bad "$f missing or wrong path"
done
head -1 integrations/cursor/defuse.mdc | grep -qx -- '---' && grep -q '^alwaysApply: false' integrations/cursor/defuse.mdc && pass "cursor rule frontmatter" || bad "cursor rule frontmatter"

[ $fail -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit $fail
