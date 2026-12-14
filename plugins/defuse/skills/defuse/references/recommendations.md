# Personal protection plan: rules

Input: the `key=value` output of `scripts/machine-check.sh` (macOS/Linux) or `scripts/machine-check.ps1` (Windows).

Go through the rules below. Keep only those whose condition matches, sort them by priority (**Now** → **This week** → **Nice to have**), and show **at most 8**: the user should be able to finish the list. Say which facts were `unknown` instead of guessing.

For each item, write one line on what to do and one on why, then the steps for their OS. Offer to do the items marked *agent can do* (with approval). For OS security settings, give the steps and let the user click.

## Now

| Rule | Condition | Recommendation | Why |
|---|---|---|---|
| disk-encryption | `disk_encryption=off` | Turn on FileVault (macOS: System Settings → Privacy & Security → FileVault) · BitLocker (Windows: Settings → Privacy & security → Device encryption) · LUKS needs a reinstall on Linux. Store the recovery key in a password manager. | A lost or stolen laptop otherwise hands over every repo and secret on it. |
| os-updates | `os_updates_pending` > 0, or Windows `last-installed-N-days-ago` with N > 30 | Install pending OS updates now and restart. | Stealers chain known OS bugs that updates already fixed. |
| gh-broad-scopes | `gh_broad_scopes` ≠ `none` | `gh auth refresh -h github.com -r <scope>` for each broad scope (e.g. `admin:org`). *Agent can do.* | A stolen `gh` token with `admin:org` can change every org's settings. |
| plaintext-git-token | `git_plaintext_credentials=yes` | Delete `~/.git-credentials` after rotating the token, and use `gh auth login` or SSH. *Agent can do (ask first).* | This file is a GitHub token in plain text, the first thing a stealer reads. |
| remote-access | `remote_login=on` or `screen_sharing=on` | If not used on purpose, turn it off: macOS Settings → General → Sharing (Remote Login, Screen Sharing) · Windows Settings → System → Remote Desktop, and stop the `sshd` service · Linux `sudo systemctl disable --now ssh`. | An open door that attackers can reuse after stealing a password or key. |
| security-disabled | `sip=off` or `gatekeeper=off` (on Windows `gatekeeper` means Defender real-time protection) | Turn it back on: macOS `csrutil enable` from Recovery, `spctl --master-enable` · Windows Security → Virus & threat protection → Real-time protection. | Disabled OS protection is how "cracked app" installers get in. |

## This week

| Rule | Condition | Recommendation | Why |
|---|---|---|---|
| touch-to-push key | `ssh_key` is `plain-file` or `none`, and `key_store=secure-enclave` | Install **Secretive** (`brew install --cask secretive`), create a key with "Require authentication", add it to GitHub as an auth **and** signing key, and remove the old key files. | Malware can't push hundreds of branches when every push needs your fingerprint. |
| | …and `key_store=tpm` (Windows) | Use **Windows Hello** for SSH: `ssh-keygen -t ecdsa-sk` with Windows Hello as the authenticator (OpenSSH 8.9+), or a FIDO key. | Same reason, using the TPM you already have. |
| | …and `key_store=none` or `tpm` on Linux | Buy a FIDO2 security key (YubiKey, Google Titan; about $25–55) and use `ssh-keygen -t ed25519-sk -O verify-required`. | Same reason; the key never leaves the device. |
| commit-signing | `commit_signing=false` | `git config --global gpg.format ssh`, `user.signingkey <pubkey>`, `commit.gpgsign true`; turn on Vigilant mode on GitHub. *Agent can do once a key exists.* | Forged commits then show as "Unverified", as in this incident. |
| containers | `containers=none` | Install a container runtime and open projects in dev containers (`templates/devcontainer.json`). RAM < 16 GB: **OrbStack** (macOS) or **Podman Desktop** (Windows/Linux), which use less memory than Docker Desktop. RAM ≥ 16 GB: any of OrbStack, Docker Desktop or Podman. Free disk < 30 GB: clear space first; images take 5–20 GB. | Project code then runs in a box that can't see your home folder, keys or other repos. |
| npm-scripts | `npm_ignore_scripts=false` | Add `templates/npmrc` to each project (or `npm config set ignore-scripts true` globally and allow scripts per project). *Agent can do.* | Install scripts are the second most common way packages infect laptops. |
| node-version | `node_supported=no` | Install the current LTS through a version manager (`fnm`, `volta`, `nvm` or `mise`) and remove the old one. | Unsupported Node gets no security fixes. |
| backup | `backup=none` or `unknown` | Set up backups: Time Machine (macOS) · File History or OneDrive (Windows) · Déjà Dup or restic (Linux). Keep one copy offline. | After the next incident you can wipe the machine without losing work. |
| firewall | `firewall=off` | Turn on the firewall (macOS Settings → Network → Firewall, plus stealth mode · `sudo ufw enable` on Linux). Add an outbound monitor: **LuLu** (macOS), **OpenSnitch** (Linux), Windows Firewall outbound rules. | Blocks inbound probes and shows when a `node` process calls home. |
| secrets-on-disk | `env_files` > 10, `private_key_files` > 0, or `cloud_credentials` ≠ `none` | Move secrets into a password manager or secret store (1Password/Bitwarden CLI, `op run`, Doppler, Infisical), delete key files you already rotated, and give `.env` files only to the project that needs them. | One stealer run copies every file it can find; fewer files means less to rotate next time. |
| workspace-trust | `workspace_trust=off` | Turn on VS Code/Cursor Workspace Trust (`"security.workspace.trust.enabled": true`) and open unknown repos in Restricted Mode. *Agent can do.* | Stops tasks and extensions from running automatically when you open a folder. |

## Nice to have

| Rule | Condition | Recommendation | Why |
|---|---|---|---|
| standard-account | `admin_user=yes` | Use a standard (non-admin) account for daily work and an admin account only to install software. | Malware then can't install system-wide persistence without your password. |
| screen-lock | `screen_lock` longer than 300 seconds or `unknown` | Require a password immediately after sleep or screen saver, and lock within 5 minutes. | Covers someone walking up to an unlocked laptop. |
| global-packages | `npm_global_packages` > 15 | Review `npm ls -g --depth=0` and remove what you don't use; prefer `npx` for one-off tools. | Every global package is code that runs with your full permissions. |
| hooks-path | `git_hooks_path` ≠ `default` | Check that the global hooks folder holds only hooks you know. | A global hooks path runs its scripts in every repo. |
| secure-boot | `secure_boot=off` | Turn on Secure Boot in firmware settings (Windows/Linux). | Blocks bootkits that survive an OS reinstall. |

## Always add
- "Run `/defuse` (or `scan-tree.mjs --git-history`) on any repo before you run it for the first time."
- "Your signatures version is `<version>`; update Defuse monthly."
