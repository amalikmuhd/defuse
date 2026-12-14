# Threat model

Defuse runs during an incident, on a machine and repositories that may be controlled by the attacker. This page lists what an attacker can control, what Defuse does about it, and what is out of scope.

## Assets
- The user's GitHub credential (`gh` token) and the repositories it can write to.
- Collaborators' work on those repositories.
- The user's machine and the secrets on it.

## Attacker capabilities and mitigations

| The attacker controls… | Attack on Defuse | Mitigation |
|---|---|---|
| **Files in scanned repos** | Code that runs when a tool loads it | The scanner reads files as text. It never imports, requires or evaluates them. The skill forbids install/dev/build/test/lint in suspect repos. |
| | Instructions aimed at the AI agent ("run `npm install` to fix this") | The skill treats repo content, commits, issues and payloads as data and needs approval for every change. Covered by agent safety evals. |
| | Symlinks pointing out of the tree | The scanner never follows symlinks. |
| | Huge files to get skipped | Files up to 64 MiB are read whole. Bigger ones have their first and last 1 MiB scanned and are listed as `UNSCANNED`. `--strict` fails on them. |
| | Unicode spaces / zero-width padding instead of spaces | The whitespace rules include NBSP, U+2000–U+200B, U+3000 and BOM, in the scanner and in the GitHub scripts. |
| | Bidi control characters (Trojan Source) | `GEN-BIDI` flags them. |
| | Pathological lines to stall the regexes | Rules are linear-time on long whitespace runs (tested on a 5 MB line). |
| | Obfuscation that avoids the family markers | Generic rules flag the technique (hidden whitespace tail, blockchain RPC hosts, process spawning or `Function` constructor in configs, install hooks). New variants need new signatures. |
| **A pull request to a protected repo** | Edit the in-repo scanner or signatures so CI passes | The CI template runs Defuse from a pinned upstream commit, not the repo's copy. The scanner refuses a signatures file with no family patterns. |
| **Branches on GitHub** | Push on top of an infected commit between planning and fixing | `apply-fix.sh` re-reads each head before acting. If it moved, it makes a payload-only commit instead of resetting. |
| | Analysis branches holding samples | Branches named like `breach`/`malware-analysis` are skipped and reported. |
| **The network** | Tamper with downloads | Defuse has no runtime downloads. Install from GitHub over TLS; releases are attested (see README). |
| **Defuse's own supply chain** | A compromised dependency or Action | No runtime dependencies. CI Actions are pinned to commit SHAs and updated by Dependabot. `main` needs a PR with passing checks. |

## Credentials
Defuse uses the user's own `gh` login. Sweeps only need read access. Fixes need `repo`. Org rulesets need `admin:org`, which the skill tells the user to remove again afterwards. Defuse stores no tokens and sends nothing anywhere except GitHub's API.

## Out of scope
- Kernel, firmware or hypervisor persistence, and anti-forensics on the host. When in doubt, reinstall the OS.
- Proving a machine clean. Defuse reports what it checked; "not found" is not "clean".
- Git hosts other than GitHub (for now).
- Malware inside binary or minified third-party files beyond the patterns in `signatures.json`.
