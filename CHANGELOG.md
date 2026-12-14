# Changelog

## 0.1.0 (2026-12-14)

First release.

- `/defuse` skill: triage, machine scan (macOS, Linux, Windows), GitHub account sweep, fix planning, verified fixes, credential rotation, owner messages, hardening.
- `scan-tree.mjs`: dependency-free scanner for working trees.
- `sweep-github.sh`, `plan-fix.sh`, `apply-fix.sh`: resumable GitHub sweep including read-only repos and every branch, exact-reset or payload-only fix commits, dry run by default.
- Templates: CI workflow, pre-commit and pre-push hooks, dev container, `.npmrc`.

### Signatures
- `2026.12.14`: blockchain dead-drop config loader (`global.o=`, `global.i=`, `_$_xxxx` string tables, `global['_V']`, C2 `198.105.127.210`, XOR keys) plus generic config-injection heuristics.
