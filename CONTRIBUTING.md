# Contributing to Defuse

Thanks for helping. A few rules keep this project safe for everyone.

## Never commit live malware
Test fixtures must be **inert**: they match the signatures but contain no executable logic (see `tests/fixtures/infected/`). For a new variant, share hashes, the marker strings, and a truncated or defanged excerpt. Never the full payload.

## Adding or changing a signature
1. Edit `plugins/defuse/skills/defuse/signatures.json`: add a pattern with `id`, `severity`, `scope`, `regex` and a plain-English `why`.
2. If it's a family marker, add the matching POSIX ERE to `DEFUSE_ERE_FAMILY` in `scripts/lib.sh` so the GitHub sweep finds it too.
3. Add an inert fixture that triggers it and, if it could misfire, a clean fixture that must **not** trigger it.
4. Bump `version` in `signatures.json` (`YYYY.MM.DD`, with `.N` for a second change on the same day) and note it under **Signatures** in `CHANGELOG.md`.
5. Run `tests/run.sh`.

## Changing the skill or scripts
- Keep every script read-only unless it's `apply-fix.sh`, and keep `apply-fix.sh` a dry run without `--yes`.
- Scripts must run on macOS's default bash 3.2 (no associative arrays, no `mapfile`).
- Nothing may install dependencies or execute code from a scanned repo.
- Run `tests/run.sh` before opening a PR. CI runs it too.

## Agent safety evals
`plugins/defuse/skills/defuse/evals/` holds test cases for the skill's behaviour: ignoring instructions planted in repos, asking before changes, not over-triggering. They are real model runs (billed). With Claude Code, run them from the skill folder:
```bash
claude plugin eval . --allow-tools Write,Edit,Bash --scaffold
```
Add a case whenever you change the skill's ground rules.

## Style
Plain language. The people using this are often stressed and not security specialists.
