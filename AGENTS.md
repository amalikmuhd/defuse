# AGENTS.md

This repository is **Defuse**, an incident-response playbook for config-file supply-chain malware.

- To **use** Defuse on an incident, read `plugins/defuse/skills/defuse/SKILL.md` and follow it. Scripts are in `plugins/defuse/skills/defuse/scripts/`.
- To **work on** this repo: keep scripts bash 3.2-compatible and read-only (only `apply-fix.sh` changes anything, and only with `--yes`); never add live malware (fixtures must be inert); run `bash tests/run.sh` before committing. See CONTRIBUTING.md.
