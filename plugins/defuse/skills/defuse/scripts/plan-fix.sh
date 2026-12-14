#!/usr/bin/env bash
# Defuse: decide how to fix each infected branch from a sweep. READ-ONLY.
#
# For every row of hits.tsv it picks the safest fix:
#   RESET   the branch head is still exactly the injected commit, and the commit before it
#           differs ONLY in the infected file(s), which are clean there. Restores that commit.
#   COMMIT  anything else (people pushed on top, or the diff touches other files):
#           a new commit that strips the payload from the infected file(s) only.
#   SKIP    branches that look like malware-analysis branches (they hold samples on purpose).
#
# Usage: plan-fix.sh --out DIR      (the same DIR given to sweep-github.sh)
# Writes DIR/plan.tsv: repo, branch, head, clean_sha|-, action, files, can_push, injected_at, injected_by
set -u
. "$(dirname "$0")/lib.sh"
OUT=""
while [ $# -gt 0 ]; do case $1 in --out) OUT=$2; shift 2;; -h|--help) sed -n '2,16p' "$0"; exit 0;; *) die "unknown option $1";; esac; done
[ -n "$OUT" ] && [ -f "$OUT/hits.tsv" ] || die "--out DIR with a hits.tsv from sweep-github.sh is required"
need
: > "$OUT/plan.tsv"
ANALYSIS_RE='(^|[/_-])(breach|malware|analysis|ioc|forensic|quarantine)([/_-]|$)'

while IFS=$'\t' read -r repo branch head files; do
  [ -n "$head" ] || continue
  push=$(awk -F'\t' -v r="$repo" '$1==r{print $2; exit}' "$OUT/repos.tsv"); push=${push:-unknown}
  # Who put this exact head there, and what was there before?
  ev=$(ghx --paginate "repos/$repo/activity?ref=refs/heads/$branch&time_period=year&per_page=100" \
        -q ".[] | select(.after==\"$head\") | [.activity_type, .actor.login, .before, .timestamp] | @tsv" 2>/dev/null | head -1)
  typ=$(printf '%s' "$ev" | cut -f1); who=$(printf '%s' "$ev" | cut -f2)
  before=$(printf '%s' "$ev" | cut -f3); when=$(printf '%s' "$ev" | cut -f4)
  action=COMMIT; clean=-
  if echo "$branch" | grep -qiE "$ANALYSIS_RE"; then
    action=SKIP
  elif [ "$typ" = force_push ] && [ -n "$before" ] && [ "$before" != 0000000000000000000000000000000000000000 ]; then
    want=$(printf '%s\n' $files | sort | tr '\n' ' ')
    got=$(diff <(tree_listing "$repo" "$head") <(tree_listing "$repo" "$before") 2>/dev/null | grep -E '^[<>]' | awk '{print $2}' | sort -u | tr '\n' ' ')
    if [ -n "$got" ] && [ "$got" = "$want" ] && [ -z "$(infected_files "$repo" "$before" "$OUT/blobcache")" ]; then
      action=RESET; clean=$before
    fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$repo" "$branch" "$head" "$clean" "$action" "$files" "$push" "${when:--}" "${who:--}" >> "$OUT/plan.tsv"
done < "$OUT/hits.tsv"

echo "PLAN (nothing has been changed):"
awk -F'\t' '{printf "  %-7s %-45s %-35s %s\n", $5, $1, $2, ($7=="true" ? "" : "[no write access]")}' "$OUT/plan.tsv"
echo
awk -F'\t' '{a[$5]++} END{for(k in a) printf "  %d %s\n", a[k], k}' "$OUT/plan.tsv"
echo "Full plan: $OUT/plan.tsv"
