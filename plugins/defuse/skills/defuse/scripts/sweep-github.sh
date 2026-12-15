#!/usr/bin/env bash
# Defuse: sweep a GitHub account for injected config-file malware. READ-ONLY.
#
# Finds every repo the account can see (including ones it can now only READ: access may have
# shrunk since the attack), pulls the account's push/force-push history, then scans EVERY branch
# of each touched repo, not just branches whose head is a force-push, because later normal
# pushes hide infected commits underneath.
#
# Usage: sweep-github.sh --out DIR [--user LOGIN] [--period year|quarter|month] [--repo OWNER/NAME]... [--repos FILE] [--all-repos] [--jobs N]
#   --out DIR     working dir (resumable: re-run to continue after an interruption)
#   --user LOGIN  whose pushes to trace (default: the logged-in gh user)
#   --repo O/N    one project only: scan every branch of this repo, whoever pushed (repeatable)
#   --repos FILE  scan only these owner/name repos (one per line)
#   --all-repos   scan every visible repo, not only ones the account pushed to
#   --jobs N      repos scanned in parallel (default 4; 1 = sequential)
#
# Writes in DIR: repos.tsv, activity.tsv, targets.txt, hits.tsv (repo, branch, head sha, files),
#                others.tsv (other accounts that force-pushed to the same repos).
set -u
. "$(dirname "$0")/lib.sh"

OUT=""; USER_LOGIN=""; PERIOD=year; REPOS_FILE=""; ALL=0; JOBS=4; ONE_REPOS=
while [ $# -gt 0 ]; do
  case $1 in
    --out) OUT=$2; shift 2;; --user) USER_LOGIN=$2; shift 2;; --period) PERIOD=$2; shift 2;;
    --repos) REPOS_FILE=$2; shift 2;; --repo) ONE_REPOS="$ONE_REPOS $2"; shift 2;; --all-repos) ALL=1; shift;; --jobs) JOBS=$2; shift 2;;
    -h|--help) sed -n '2,20p' "$0"; exit 0;; *) die "unknown option $1";;
  esac
done
[ -n "$OUT" ] || die "--out DIR is required"
need
mkdir -p "$OUT/blobcache" "$OUT/commitcache" "$OUT/hits.d" "$OUT/done"
# --repo: a single project. Scan all its branches even if this account never pushed there.
if [ -n "$ONE_REPOS" ]; then
  for r in $ONE_REPOS; do
    case $r in */*) ;; *) die "--repo needs owner/name, got '$r'";; esac
    echo "$r"
  done > "$OUT/repos.input"
  REPOS_FILE="$OUT/repos.input"; ALL=1
fi
[ -n "$USER_LOGIN" ] || USER_LOGIN=$(ghx user -q .login) || die "cannot read gh user"
note "tracing pushes by '$USER_LOGIN' over the last $PERIOD"

# 1. Every visible repo, with current permission.
if [ ! -s "$OUT/repos.tsv" ]; then
  if [ -n "$REPOS_FILE" ]; then
    while read -r r; do [ -n "$r" ] && ghx "repos/$r" -q '[.full_name, .permissions.push, .permissions.admin] | @tsv'; echo; done < "$REPOS_FILE" | grep . > "$OUT/repos.tsv"
  else
    ghx --paginate 'user/repos?affiliation=owner,collaborator,organization_member&per_page=100' \
      -q '.[] | [.full_name, .permissions.push, .permissions.admin] | @tsv' > "$OUT/repos.tsv" || die "cannot list repos"
  fi
fi
note "$(wc -l < "$OUT/repos.tsv" | tr -d ' ') repos visible"

# 2. The account's pushes and force-pushes, plus other accounts' force-pushes, per repo.
if [ ! -f "$OUT/done/_activity" ]; then
  : > "$OUT/activity.tsv"; : > "$OUT/others.tsv"
  cut -f1 "$OUT/repos.tsv" | while read -r r; do
    ghx --paginate "repos/$r/activity?time_period=$PERIOD&per_page=100" \
      -q ".[] | select(.activity_type==\"push\" or .activity_type==\"force_push\") | [\"$r\", .timestamp, .actor.login, .activity_type, .ref, .before, .after] | @tsv" 2>/dev/null \
    | awk -F'\t' -v u="$USER_LOGIN" -v A="$OUT/activity.tsv" -v O="$OUT/others.tsv" \
        '$3==u {print >> A} $3!=u && $4=="force_push" {print >> O}'
  done
  touch "$OUT/done/_activity"
fi
note "$(grep -c . "$OUT/activity.tsv" || true) pushes by $USER_LOGIN, $(awk -F'\t' '$4=="force_push"' "$OUT/activity.tsv" | wc -l | tr -d ' ') of them force-pushes"

# 3. Targets: repos the account pushed to (or every repo with --all-repos).
if [ $ALL -eq 1 ]; then cut -f1 "$OUT/repos.tsv"; else cut -f1 "$OUT/activity.tsv"; fi | sort -u > "$OUT/targets.txt"
note "$(wc -l < "$OUT/targets.txt" | tr -d ' ') repos to scan branch by branch"

# 4. Scan every branch of every target, several repos at once. Resumable per repo.
# Verdicts are cached by blob SHA and by commit SHA (many branches share a head commit).
scan_repo() { # repo
  local r=$1 key n=0 h=0 b sha files
  key=$(echo "$r" | tr '/' '_')
  : > "$OUT/hits.d/$key.tsv"
  while IFS=$'\t' read -r b sha; do
    [ -n "$sha" ] || continue
    n=$((n+1))
    if [ -f "$OUT/commitcache/$sha" ]; then files=$(cat "$OUT/commitcache/$sha")
    else files=$(infected_files "$r" "$sha" "$OUT/blobcache"); printf '%s' "$files" > "$OUT/commitcache/$sha"; fi
    if [ -n "$files" ]; then printf '%s\t%s\t%s\t%s\n' "$r" "$b" "$sha" "$files" >> "$OUT/hits.d/$key.tsv"; h=$((h+1)); fi
  done <<EOF
$(ghx "repos/$r/branches?per_page=100" --paginate -q '.[] | [.name, .commit.sha] | @tsv')
EOF
  printf '%-60s %4d branches  %d infected\n' "$r" "$n" "$h" >&2
  touch "$OUT/done/$key"
}

while read -r r; do
  [ -f "$OUT/done/$(echo "$r" | tr '/' '_')" ] && continue
  while [ "$(jobs -rp | wc -l | tr -d ' ')" -ge "$JOBS" ]; do sleep 0.3; done
  scan_repo "$r" &
done < "$OUT/targets.txt"
wait
sort "$OUT"/hits.d/*.tsv 2>/dev/null | grep . > "$OUT/hits.tsv"

total=$(grep -c . "$OUT/hits.tsv" || true)
echo "SWEEP DONE: $total infected branch(es) in $(cut -f1 "$OUT/hits.tsv" | sort -u | grep -c . || true) repo(s). Details: $OUT/hits.tsv"
[ "$total" -gt 0 ] && exit 1 || exit 0
