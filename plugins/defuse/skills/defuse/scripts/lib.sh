# shellcheck shell=bash
# Shared helpers for Defuse's GitHub scripts. Source it; don't run it.
# Compatible with bash 3.2 (macOS default): no associative arrays, no mapfile.

# Patterns as POSIX ERE, for grep -E over text fetched from the GitHub API.
# Kept in step with signatures.json (critical family markers + hidden whitespace tail).
DEFUSE_ERE_FAMILY="global\\.o *= *['\"][0-9]+-|global\\.i *= *['\"][0-9]+-[0-9]+|global\\[['\"]_V['\"]\\] *=|var _\\\$_[0-9a-f]{4} *= *\\( *function|198\\.105\\.127\\.210"
# One whitespace unit, as bytes: space, tab, or the UTF-8 encodings of NBSP, U+2000-U+200B, U+3000 and BOM,
# so padding with Unicode spaces is caught too. grep/awk must run byte-wise (LC_ALL=C, set below).
DEFUSE_WS_UNIT=$(printf '( |\t|\302\240|\342\200[\200-\213]|\343\200\200|\357\273\277)')
DEFUSE_ERE_WS="${DEFUSE_WS_UNIT}{200,}[^ 	]"
export LC_ALL=C
# Build/tool config files: where this family injects (as a jq regex).
DEFUSE_CONFIG_JQ='(^|/)(\\.?eslintrc(\\.[cm]?js)?|[^/]*\\.config\\.[cm]?[jt]s|metro\\.config\\.js)$'

die()  { echo "defuse: $*" >&2; exit 2; }
note() { echo "defuse: $*" >&2; }

need() {
  command -v gh >/dev/null 2>&1 || die "GitHub CLI (gh) is required: https://cli.github.com"
  gh auth status >/dev/null 2>&1 || die "gh is not logged in. Run: gh auth login"
}

# gh api with retry/backoff on rate limits and transient errors. All args pass through.
ghx() {
  local try=0 out rc
  while :; do
    out=$(gh api "$@" < /dev/null 2>&1); rc=$?
    if [ $rc -eq 0 ]; then printf '%s' "$out"; return 0; fi
    case "$out" in
      *"rate limit"*|*"secondary rate"*|*"HTTP 403"*|*"HTTP 429"*|*"HTTP 502"*|*"HTTP 503"*)
        try=$((try+1)); [ $try -gt 5 ] && { printf '%s' "$out" >&2; return $rc; }
        note "GitHub rate limit or error, waiting $((try*20))s (try $try/5)"; sleep $((try*20));;
      *) printf '%s' "$out" >&2; return $rc;;
    esac
  done
}

b64d() { base64 --decode 2>/dev/null || base64 -D; }

# blob_is_infected REPO BLOB_SHA CACHE_DIR -> exit 0 if infected. Caches verdict by blob SHA.
blob_is_infected() {
  local repo=$1 blob=$2 cache=$3 c="$3/$2"
  if [ ! -f "$c" ]; then
    if ghx "repos/$repo/git/blobs/$blob" -q .content | b64d | grep -qE "$DEFUSE_ERE_FAMILY|$DEFUSE_ERE_WS"; then
      echo HIT > "$c"; else echo ok > "$c"; fi
  fi
  [ "$(cat "$c")" = HIT ]
}

# config_files REPO SHA -> "path<TAB>blobsha" lines for config files in that tree.
config_files() {
  ghx "repos/$1/git/trees/$2?recursive=1" \
    -q ".tree[] | select(.type==\"blob\") | select(.path|test(\"$DEFUSE_CONFIG_JQ\")) | select(.path|test(\"(^|/)node_modules/\")|not) | [.path, .sha] | @tsv"
}

# infected_files REPO SHA CACHE -> space-separated infected config paths ("" if none).
infected_files() {
  local repo=$1 sha=$2 cache=$3 p b hits=""
  while IFS=$'\t' read -r p b; do
    [ -n "$b" ] || continue
    blob_is_infected "$repo" "$b" "$cache" && hits="$hits $p"
  done <<EOF
$(config_files "$repo" "$sha")
EOF
  echo "${hits# }"
}

# tree_listing REPO SHA -> sorted "path blobsha" for every file (for exact-diff checks).
tree_listing() { ghx "repos/$1/git/trees/$2?recursive=1" -q '.tree[] | select(.type=="blob") | "\(.path) \(.sha)"' | sort; }
