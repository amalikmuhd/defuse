# Changelog

## 0.7.0 (2026-12-15)

- **Which branches are still dangerous.** `--git-history` now also says which branches, remote-tracking branches, tags and stashes still have an infected file in their latest version, separately from infected versions that only exist deep in history under a later fix. `--tips-only` lists only the dangerous ones and sets the exit code from them. It stays fast with thousands of branches (3.5 s for 1,366 refs).
- The machine scan uses it on every local clone and proposes the smallest fix per branch: fast-forward to the fixed GitHub branch, delete a local branch whose commits are all on GitHub, or a payload-only commit.

## 0.6.0 (2026-12-15)

- **Full check.** `/defuse full` (or "check my whole laptop and GitHub") checks the whole machine and account when nothing has happened yet. It only reads, and moves into fixing only if something is found and you approve.
- **Whole home folder.** The machine scan now covers every project in your home folder, not just code folders (`scan-tree.mjs --exclude`), and runs `--git-history` on every clone it finds (`--repos-out`).
- **Secrets stay out of the chat.** New `redact.sh` / `redact.ps1` mask tokens, passwords and keys in process lists, shell history and git remotes before Claude sees them.
- Defuse's own inert test samples are recognised by exact SHA-256 and no longer show up as infections in a whole-machine scan (`--scan-samples` to include them).
- The skill asks you to keep permission prompts on during a check.
- README: a "How to use" table for the three modes. The "fully local" promise now says plainly what reaches the model.

## 0.5.0 (2026-12-15)

- **Project mode.** Check and clean one project instead of the whole machine and account: `/defuse` in a project folder, `/defuse path`, `/defuse owner/repo`, or "is this repo safe?". It scans the folder, its git history and every branch of its GitHub repo. If the code was already run, it switches to the full incident.
- `sweep-github.sh --repo owner/name` scans every branch of one repo, whoever pushed.

## 0.4.0 (2026-12-14)

- **Personal protection plan (Phase 9).** After cleanup, `machine-check.sh` / `machine-check.ps1` read the machine (hardware key store, RAM, disk, encryption, updates, firewall, remote access, backups, dev tools, git/GitHub setup, number of secret files; read-only, no secrets printed). The skill then recommends at most 8 fixes that fit it, grouped Now / This week / Nice to have (`references/recommendations.md`).
- Author and social links.

## 0.3.0 (2026-12-14)

Security
- The scanner no longer skips large files silently. Files over 64 MiB get their first and last 1 MiB scanned and are listed as UNSCANNED; `--strict` fails on them.
- It refuses a signatures file with no malware-family patterns.
- The CI template runs Defuse from a pinned upstream commit, so a pull request can't weaken the scan.
- Unicode-space and zero-width padding is detected (scanner and GitHub scripts) and stripped.
- New `GEN-BIDI` rule (Trojan Source). Invisible characters are escaped in excerpts.
- The whitespace rule runs in linear time (a 5 MB line in under 1 s).
- New THREAT_MODEL.md.

Detection
- `--git-history` scans every file version reachable from branches, tags, stashes and reflogs.
- `--sarif` output; the CI template uploads it to the Security tab.
- Warning when signatures are more than 60 days old.

Performance
- The scanner reads only code, package and lock files (7.2 s → 2.6 s on 32k real files). New benchmark.
- The GitHub sweep scans 4 repos in parallel (`--jobs`) and caches verdicts by commit (117 s → 50 s on 7 real repos, 41 hits each time).

Project
- Actions pinned to SHAs, plus Dependabot, ShellCheck, OpenSSF Scorecard, and attested releases with checksums.
- CODEOWNERS, issue templates, code of conduct.
- Agent safety evals: planted instructions, approval before changes, over-triggering.
- The scanner is tested on Windows; Windows usage is documented.

## 0.2.0 (2026-12-14)

- Cursor rule (`integrations/cursor/defuse.mdc`) and an `AGENTS.md` snippet for Codex, Copilot, Windsurf and other agents. Both point to the same playbook, installed with `git clone … ~/.defuse`.
- `AGENTS.md` for agents working on this repo.

## 0.1.0 (2026-12-14)

First release.

- `/defuse` skill: triage, machine scan (macOS, Linux, Windows), GitHub account sweep, fix planning, verified fixes, credential rotation, owner messages, hardening.
- `scan-tree.mjs`: dependency-free scanner for working trees.
- `sweep-github.sh`, `plan-fix.sh`, `apply-fix.sh`: resumable GitHub sweep including read-only repos and every branch, exact-reset or payload-only fix commits, dry run by default.
- Templates: CI workflow, pre-commit and pre-push hooks, dev container, `.npmrc`.

### Signatures
- `2026.12.14`: blockchain dead-drop config loader (`global.o=`, `global.i=`, `_$_xxxx` string tables, `global['_V']`, C2 `198.105.127.210`, XOR keys) plus generic config-injection heuristics.
