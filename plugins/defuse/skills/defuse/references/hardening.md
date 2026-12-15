# Hardening

For advice that fits the user's own machine (key store, RAM, OS settings), run `scripts/machine-check.sh` / `machine-check.ps1` and use `recommendations.md`. This file covers repos and accounts.

Offer each step, explain the trade-off in one sentence, apply only with approval, then prove it works.

## 1. Rulesets: a stolen credential can't rewrite history
Needs: public repo, or private repo under an org on **Team** (or higher), or a personal account on **Pro**. Free private personal repos return 403 ("Upgrade to GitHub Pro"); suggest transferring active work repos to an org on Team, archiving unused ones, or Pro.

```bash
# Block force-push on every branch
gh api -X POST repos/OWNER/REPO/rulesets --input - <<'EOF'
{"name":"Block force-push on all branches","target":"branch","enforcement":"active","bypass_actors":[],
 "conditions":{"ref_name":{"include":["~ALL"],"exclude":[]}},"rules":[{"type":"non_fast_forward"}]}
EOF
# Default branch: PR + verified signatures (GitHub signs merges made in its UI)
gh api -X POST repos/OWNER/REPO/rulesets --input - <<'EOF'
{"name":"Default branch: PR + signed commits","target":"branch","enforcement":"active","bypass_actors":[],
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":false,"require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":false,"allowed_merge_methods":["merge","squash"]}},
          {"type":"required_signatures"}]}
EOF
```
Org-wide versions go to `orgs/ORG/rulesets` (needs the `admin:org` scope; remove it again afterwards with `gh auth refresh -r admin:org`).

**Prove it:** create a throwaway branch, try `gh api -X PATCH repos/OWNER/REPO/git/refs/heads/<tmp> -f sha=<parent> -F force=true` and expect "Cannot force-push to this branch", then delete the branch.

**Tell the team:** merge `main` into feature branches instead of rebasing; use "Merge" or "Squash" (rebase-merge produces unsigned commits).

## 2. Pushes need a human
- macOS: **Secretive** (Secure Enclave key, Touch ID per use). Linux/Windows: a FIDO key with `ssh-keygen -t ed25519-sk`.
- Add the public key at GitHub as both an **authentication** and a **signing** key; turn on Vigilant mode.
- `git config --global gpg.format ssh; git config --global user.signingkey <pubkey>; git config --global commit.gpgsign true`
- Switch remotes to SSH; remove stored HTTPS tokens (Keychain / `~/.git-credentials` / Credential Manager) and use `gh` with short logins.

Malware can't silently push hundreds of branches when each push needs a touch.

## 3. Never run project code on the host
Use `../../../templates/devcontainer.json` (OrbStack/Docker Desktop/Podman + VS Code Dev Containers). The container sees only that repo and its own env; no home folder, SSH keys, wallets or other repos. Run the scanner in `postCreateCommand` before installing.

## 4. npm hardening
Copy `../../../templates/npmrc` to the repo as `.npmrc` (or the container's home). Install scripts stay off unless a package is explicitly allowed.

## 5. Scanner in every repo (via PR)
- **CI:** add `../../../templates/supply-chain-scan.yml` as `.github/workflows/supply-chain-scan.yml`. Replace `__DEFUSE_COMMIT__` with the commit SHA of the Defuse release in use (`gh api repos/amalikmuhd/defuse/commits/<tag> -q .sha`). CI then runs a scanner the pull request can't modify. Make `supply-chain-scan` a required status check where the plan allows.
- **Local hooks (optional):** copy `scripts/scan-tree.mjs` to `scripts/defuse-scan.mjs` and `signatures.json` to `scripts/defuse-signatures.json`, then install `templates/hooks/` (or wire them into husky/lefthook). Hooks are a convenience; CI is the control.

## 6. Outbound firewall
macOS LuLu, Linux OpenSnitch, Windows: `New-NetFirewallRule -DisplayName "Block C2" -Direction Outbound -RemoteAddress 198.105.127.210 -Action Block`. Alert on `node` reaching the blockchain RPC hosts in `ioc.md`.
