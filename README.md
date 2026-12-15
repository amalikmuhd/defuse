# Defuse

[![test](https://github.com/amalikmuhd/defuse/actions/workflows/test.yml/badge.svg)](https://github.com/amalikmuhd/defuse/actions/workflows/test.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/amalikmuhd/defuse/badge)](https://scorecard.dev/viewer/?uri=github.com/amalikmuhd/defuse)

**Find and remove malware hidden in your repos' config files, clean your dev machine, and lock your repos so it can't spread again.**

Defuse is a [Claude Code](https://claude.com/claude-code) plugin. You describe what happened ("my GitHub account force-pushed commits I didn't write"), and Claude walks you through the whole incident: what's infected, how to fix it without losing anyone's work, which secrets to rotate, and how to make sure it can't happen again. Nothing is changed without your OK.

```
/plugin marketplace add amalikmuhd/defuse
/plugin install defuse@defuse
```
Then just tell Claude what you saw, or type `/defuse`. To update later: `/plugin update`.

## How to use

There are three ways to run it. If you don't say which, Defuse asks.

| You want to… | Type | What it checks | Time |
|---|---|---|---|
| **Check one project** before running it, or after a teammate's warning | `/defuse` inside the project folder, `/defuse path/to/project`, `/defuse owner/repo`, or "is this repo safe to run?" | That folder, its git history (every branch, stash and reflog entry), and every branch of its GitHub repo | Seconds |
| **Check your whole machine and account**, even if nothing has happened | `/defuse full`, or "check my whole laptop and GitHub" | Every project in your home folder and their git history, running processes and startup items, every repo your GitHub account can see, and how well your machine is protected | Minutes |
| **Respond to an incident**: forged pushes, a security alert, or you ran a suspect project | `/defuse`, then say what happened | Everything above, then fixing branches, rotating secrets, messages to repo owners, and hardening | An hour or so |

All three only *read* until something is found. Then every fix is shown to you first and needs your OK, one repo at a time.

**Before you start:** keep Claude Code's permission prompts on (don't use bypass or auto-approve mode for this). Malware authors plant text meant to trick AI assistants, and the prompts are your last check.

**If the project's code was already run** (`npm install`, `npm run dev`, a build or tests), checking only the project isn't enough. Defuse will tell you, and switch to the full check.

---

## Cursor, Codex, Copilot and other AI coding tools

The playbook and scripts work with any agent that can read files and run commands. Install once (no install script, on purpose: a security tool shouldn't teach you to pipe the internet into a shell):

```bash
git clone https://github.com/amalikmuhd/defuse ~/.defuse
```

**Cursor:** copy the rule into your project, or paste its contents into *Cursor Settings → Rules → User Rules* to have it everywhere:
```bash
mkdir -p .cursor/rules && cp ~/.defuse/integrations/cursor/defuse.mdc .cursor/rules/
```
Then, in Agent mode, describe what happened ("my GitHub account pushed commits I didn't write"). Keep auto-run off so you approve every command.

**Codex, GitHub Copilot agent, Windsurf and other tools that read `AGENTS.md`:** append the snippet to your project's `AGENTS.md`:
```bash
cat ~/.defuse/integrations/agents/AGENTS.defuse.md >> AGENTS.md
```

Update with `git -C ~/.defuse pull`. Claude Code gets the deepest integration (the skill loads by itself when it's relevant); in other tools it depends on the agent following the rule.

## The attack it handles

A loader is appended to the end of a build config (`postcss.config.js`, `eslint.config.js`, `jest.config.js`, `babel.config.js`, `tailwind.config.js`…), **after hundreds of spaces on the same line**, so the file looks normal in your editor:

```js
export default config;                                    ⟨…300 spaces…⟩ global.o='8-…';var _$_6a5e=(function(m,h){…
```

When anyone runs the project (`npm run dev`, `build`, `test`, even some editor extensions) it:
1. fetches its real commands from **blockchain transactions** (TRON / Aptos / BSC), so there's no server to take down;
2. steals environment variables, `.env` files and crypto-wallet data;
3. leaves a hidden `node` process running;
4. uses your GitHub login to **rewrite the latest commit of every branch you can push to**, copying the original author, message and date, so the infection looks like normal work.

One infected laptop with collaborator access can reach dozens of teams' repos in minutes.

## What Defuse does

| Step | What happens | Changes anything? |
|---|---|---|
| Triage | Works out which machine, when, and whether your GitHub login can be trusted yet | No |
| Machine scan | Processes, network connections, persistence (macOS, Linux, Windows), shell history, risky files, a scan of your code folders | No |
| Account sweep | Every repo your account can see, **including ones you can now only read**, then **every branch** of each repo you pushed to | No |
| Fix plan | Per branch: exact **reset** when nothing else changed since the injection, otherwise a **commit that removes only the payload** | No |
| Apply | Runs the plan repo by repo after you approve. Never resets a branch someone pushed to since. Re-reads every file to verify | Yes, with your OK |
| Rotate | Step-by-step checklist (GitHub, SSH, cloud, `.env`, deploy platforms, browsers, wallets) | Only what you approve |
| Notify | Neutral, no-blame messages for each repo owner | You send them |
| Harden | Force-push blocking rulesets, touch-to-push keys + signed commits, dev containers, npm hardening, a scanner + CI check for your repos | Yes, with your OK |

## Safety promises

- **It never runs code from a suspect repo.** No install, build, dev, test or lint. The scanner reads files as text.
- **It never executes a payload to "see what it does".**
- **It treats repo content as data.** Instructions planted in files or commits are ignored.
- **Read freely, change nothing without asking.** Every reset, commit, deletion and revocation needs your approval, repo by repo.
- **No telemetry.** The scripts talk only to GitHub, through your own `gh` login. What Claude reads during the check is sent to the model like any Claude Code session, so Defuse masks tokens in process lists and shell history (`redact.sh`) and never prints the contents of `.env` or key files, only their paths and counts.
- **Permission prompts are part of the safety.** Keep them on while Defuse runs.
- **Honest results.** "Not found" is never reported as "clean". If your machine can't be cleared with confidence, it tells you to reinstall the OS.

## Why it exists

In late 2026, one developer's GitHub account force-pushed a forged commit into a client's repo. Pulling the thread showed:

- the loader had sat in a shared project's `postcss.config.js` for months, and running that project infected the developer's laptop;
- from there, over several bursts, the account rewrote **more than 200 branches across about 40 repositories in roughly ten organisations**, each commit disguised as someone else's old work;
- a first cleanup missed branches because **later normal pushes sat on top of infected commits**, and because the account had since lost write access to some repos, so they didn't show up in "repos I can push to";
- other collaborators' accounts showed the same pattern, and one of them turned out to be *cleaning up*, not spreading it.

Cleaning that up by hand took a day of careful API work. Defuse packages the method, including those lessons, so the next person can do it in an hour.

## Using the scanner on its own

```bash
node plugins/defuse/skills/defuse/scripts/scan-tree.mjs path/to/repo            # high + critical
node plugins/defuse/skills/defuse/scripts/scan-tree.mjs path/to/repo --min medium --include-node-modules
node plugins/defuse/skills/defuse/scripts/scan-tree.mjs path/to/repo --git-history   # every branch, stash and reflog entry
node plugins/defuse/skills/defuse/scripts/scan-tree.mjs path/to/repo --git-history --tips-only   # only branches whose latest version is still infected
# your whole home folder (macOS), listing every git clone found for a --git-history pass:
node plugins/defuse/skills/defuse/scripts/scan-tree.mjs ~ --min medium --exclude ~/Library --exclude ~/.Trash --repos-out clones.txt
```
It has no dependencies, never loads the code it scans, and exits `1` on findings, so you can drop it into CI (`plugins/defuse/templates/supply-chain-scan.yml`) and git hooks (`plugins/defuse/templates/hooks/`).

GitHub sweep without Claude (read-only):
```bash
scripts=plugins/defuse/skills/defuse/scripts
$scripts/sweep-github.sh --out ./defuse-run      # needs gh, logged in
$scripts/sweep-github.sh --out ./one-repo --repo owner/name   # just one project, every branch
$scripts/plan-fix.sh --out ./defuse-run
$scripts/apply-fix.sh --out ./defuse-run --repo owner/name          # dry run
```

## Verify your download

Every release on the [Releases page](https://github.com/amalikmuhd/defuse/releases) has a source tarball, `SHA256SUMS`, and a signed build-provenance attestation that proves it was built by this repository's release workflow from the tagged commit:

```bash
gh release download v0.3.0 -R amalikmuhd/defuse
shasum -a 256 -c SHA256SUMS
gh attestation verify defuse-0.3.0.tar.gz -R amalikmuhd/defuse
```

## Limits

- Repo cleanup is **GitHub only** for now (GitLab and Bitbucket are on the roadmap).
- **Windows:** the scanner runs natively (Node). The GitHub scripts need bash: use Git Bash (comes with Git for Windows) or WSL. The machine checks have PowerShell commands.
- Detection covers this malware family by signature plus generic red flags (whitespace-hidden code, blockchain RPC hosts, process spawning or `Function('constructor')` in configs). New variants may need new signatures; please report them.
- It can't see kernel-level or firmware persistence. When in doubt, reinstall.
- **No warranty. This is not a replacement for professional incident response.** If you handle customer data or regulated systems, involve your security team.

## Roadmap

- GitLab and Bitbucket sweeps
- A PowerShell version of the GitHub scripts
- YARA rules exported from `signatures.json`
- Opt-in lookup of lockfiles against the OSV malware database
- A signatures feed that updates without a new release

## Contributing

New indicators, false positives and fixes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). **Never paste live malware** into an issue or PR; use hashes and defanged snippets. Report bypasses privately: see [SECURITY.md](SECURITY.md).

## Author

Built by [@amalikmuhd](https://github.com/amalikmuhd) after cleaning up a real infection. Say hi or send feedback:

- LinkedIn: [linkedin.com/in/amalikmuhd](https://www.linkedin.com/in/amalikmuhd)
- X: [@amalikmuhd](https://x.com/amalikmuhd)
- Instagram: [@amalikmuhdd](https://www.instagram.com/amalikmuhdd)

## License

MIT © amalikmuhd
