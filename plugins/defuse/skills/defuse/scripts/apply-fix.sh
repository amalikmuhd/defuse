#!/usr/bin/env bash
# Defuse: apply an approved fix plan. CHANGES REPOSITORIES. Dry run unless --yes is given.
#
# Usage: apply-fix.sh --out DIR [--repo owner/name] [--branch NAME] [--yes] [--trailer "Line"]
#   --repo / --branch  limit to one repo / branch (get approval per repo)
#   --yes              actually change things (without it, only prints what would happen)
#   --trailer          optional extra line for fix-commit messages (none by default)
#
# Safety:
#   RESET  only if the branch head still equals the planned head (a lease check), so work pushed
#          since the plan is never thrown away. Afterwards the file is re-read from GitHub.
#   COMMIT strips the payload from the infected file(s) only: cuts each line at the first run of
#          200+ whitespace characters, and drops the createRequire shim if nothing else uses it.
#          Refuses if any marker survives or the file would be empty.
set -u
. "$(dirname "$0")/lib.sh"
OUT=""; ONLY_REPO=""; ONLY_BRANCH=""; YES=0; TRAILER=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) OUT=$2; shift 2;; --repo) ONLY_REPO=$2; shift 2;; --branch) ONLY_BRANCH=$2; shift 2;;
    --yes) YES=1; shift;; --trailer) TRAILER=$2; shift 2;;
    -h|--help) sed -n '2,17p' "$0"; exit 0;; *) die "unknown option $1";;
  esac
done
[ -n "$OUT" ] && [ -f "$OUT/plan.tsv" ] || die "--out DIR with a plan.tsv from plan-fix.sh is required"
need
LOG="$OUT/applied.tsv"; touch "$LOG"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

strip_file() { # in -> out ; returns 1 if unsafe
  awk -v run="${DEFUSE_WS_UNIT}{200,}" '{ i = match($0, run); if (i > 0) $0 = substr($0, 1, i - 1); sub(/[ \t]+$/, ""); print }' "$1" > "$2.1"
  if grep -vE "createRequire|^const require *= " "$2.1" | grep -qE '(^|[^.[:alnum:]_])require\('; then
    cp "$2.1" "$2"
  else
    grep -vE "^import \{ *createRequire *\} from ['\"](node:)?module['\"];?$|^const require *= *createRequire\(import\.meta\.url\);?$" "$2.1" > "$2"
  fi
  # drop trailing blank lines added by the cut
  awk '{ l[NR] = $0 } END { n = NR; while (n > 0 && l[n] ~ /^[ \t]*$/) n--; for (i = 1; i <= n; i++) print l[i] }' "$2" > "$2.2" && mv "$2.2" "$2"
  [ -s "$2" ] || return 1
  grep -qE "$DEFUSE_ERE_FAMILY|$DEFUSE_ERE_WS" "$2" && return 1
  return 0
}

verify() { # repo branch files -> prints verified-clean | STILL-INFECTED
  local f
  for f in $3; do
    if ghx -H 'Accept: application/vnd.github.raw' "repos/$1/contents/$f?ref=$2" | grep -qE "$DEFUSE_ERE_FAMILY|$DEFUSE_ERE_WS"; then echo STILL-INFECTED; return; fi
  done
  echo verified-clean
}

while IFS=$'\t' read -r repo branch head clean action files _push _when _who; do
  [ -n "$ONLY_REPO" ] && [ "$repo" != "$ONLY_REPO" ] && continue
  [ -n "$ONLY_BRANCH" ] && [ "$branch" != "$ONLY_BRANCH" ] && continue
  [ "$action" = SKIP ] && { echo "SKIP    $repo $branch (analysis branch: left alone)"; continue; }
  if [ $YES -eq 0 ]; then
    echo "WOULD $action  $repo $branch  files: $files  $( [ "$action" = RESET ] && echo "-> ${clean:0:12}")"; continue
  fi
  cur=$(ghx "repos/$repo/git/ref/heads/$branch" -q .object.sha 2>/dev/null)
  if [ "$cur" != "$head" ]; then
    # Someone pushed since the plan: never reset; re-check and strip on top instead.
    [ "$action" = RESET ] && note "$repo $branch moved since planning; using a fix commit instead of a reset"
    action=COMMIT; head=$cur
    files=$(infected_files "$repo" "$cur" "$OUT/blobcache")
    [ -z "$files" ] && { printf '%s\t%s\tALREADY-CLEAN\t-\n' "$repo" "$branch" | tee -a "$LOG"; continue; }
  fi
  if [ "$action" = RESET ]; then
    new=$(ghx -X PATCH "repos/$repo/git/refs/heads/$branch" -f sha="$clean" -F force=true -q .object.sha 2>&1)
    [ "$new" = "$clean" ] && res="RESET ${head:0:8}->${clean:0:8}" || res="FAILED reset: $(echo "$new" | head -1)"
  else
    res=""
    for f in $files; do
      ghx -H 'Accept: application/vnd.github.raw' "repos/$repo/contents/$f?ref=$head" > "$WORK/in" || { res="FAILED read $f"; break; }
      blob=$(ghx "repos/$repo/contents/$f?ref=$head" -q .sha)
      if ! strip_file "$WORK/in" "$WORK/out"; then res="FAILED strip check on $f (left unchanged; fix by hand)"; break; fi
      msg="Remove injected malware from $f"$'\n\n'"This file had an obfuscated loader appended after a long run of spaces."$'\n'"Only the injected code is removed; the original config is kept."
      [ -n "$TRAILER" ] && msg="$msg"$'\n\n'"$TRAILER"
      sha=$(ghx -X PUT "repos/$repo/contents/$f" -f message="$msg" -f branch="$branch" -f sha="$blob" \
              -f content="$(base64 < "$WORK/out" | tr -d '\n')" -q .commit.sha 2>&1)
      if echo "$sha" | grep -qE '^[0-9a-f]{40}$'; then res="$res COMMIT ${sha:0:8}($f)"; head=$sha; else res="FAILED commit $f: $(echo "$sha" | head -1)"; break; fi
    done
  fi
  printf '%s\t%s\t%s\t%s\n' "$repo" "$branch" "${res# }" "$(verify "$repo" "$branch" "$files")" | tee -a "$LOG"
done < "$OUT/plan.tsv"
[ $YES -eq 0 ] && echo "(dry run: nothing changed. Re-run with --yes after the user approves.)"
exit 0
