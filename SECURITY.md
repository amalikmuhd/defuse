# Security policy

## Reporting a vulnerability or detection bypass

Please report privately through GitHub: **Security → Report a vulnerability** on this repository (private vulnerability reporting). Don't open a public issue for:

- a variant of the malware that Defuse's scanner misses;
- a way to make Defuse's scripts change a repository without approval, or reset a branch with newer work on it;
- anything that could make Defuse execute code from a scanned repository.

See [THREAT_MODEL.md](THREAT_MODEL.md) for what Defuse defends against.

Include: Defuse version (`plugins/defuse/.claude-plugin/plugin.json`), signatures version (`signatures.json` → `version`), OS, and a **defanged** sample: hashes, truncated excerpts, or the payload with its executable parts replaced. **Never attach live malware.**

You'll get an acknowledgement within 7 days.

## Supported versions

Only the latest release gets fixes. Update with `/plugin update`.
