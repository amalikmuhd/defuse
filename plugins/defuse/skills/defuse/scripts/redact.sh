#!/usr/bin/env bash
# Defuse: mask secrets in text before it is shown (stdin -> stdout). Use it on anything that may hold tokens:
# shell history, process command lines, git remotes. Read-only; it only rewrites the text that passes through.
#   e.g.  grep -E 'npm|git clone' ~/.zsh_history | scripts/redact.sh
# Masks: GitHub/GitLab/npm/Slack/OpenAI/Anthropic-style tokens, AWS key ids, user:password@ in URLs,
# and the value of any NAME=value or --flag value whose name says token/secret/password/key.
set -u
export LC_ALL=C
K='[A-Za-z0-9_-]*([Tt][Oo][Kk][Ee][Nn]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Aa][Ss][Ss][Ww]?[Oo]?[Rr]?[Dd]|[Aa][Pp][Ii][-_]?[Kk][Ee][Yy]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][-_]?[Kk][Ee][Yy]|[Aa][Cc][Cc][Ee][Ss][Ss][-_]?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh])[A-Za-z0-9_-]*'
exec sed -E \
  -e 's/(gh[pousr]_|github_pat_|glpat-|npm_|xox[abpors]-|sk-ant-|sk-)[A-Za-z0-9_-]{8,}/\1[REDACTED]/g' \
  -e 's/([Bb]earer|[Bb]asic|[Tt]oken)[[:space:]]+[A-Za-z0-9._~+\/=-]+/\1 [REDACTED]/g' \
  -e 's/(AKIA|ASIA)[0-9A-Z]{16}/\1[REDACTED]/g' \
  -e 's#(://)[^/@[:space:]]+@#\1[REDACTED]@#g' \
  -e "s/(${K}[[:space:]]*[=:][[:space:]]*)(\"[^\"]*\"|'[^']*'|[^[:space:]\"']+)/\\1[REDACTED]/g" \
  -e "s/(--?${K}[= ])[^[:space:]]+/\\1[REDACTED]/g" \
  -e 's/(-----BEGIN [A-Z ]*PRIVATE KEY-----).*/\1 [REDACTED]/'
