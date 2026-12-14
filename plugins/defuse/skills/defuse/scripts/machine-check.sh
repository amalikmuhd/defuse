#!/usr/bin/env bash
# Defuse machine check (macOS and Linux). READ-ONLY: it changes nothing, asks for no password,
# and never prints secrets, only facts and counts. Output: one key=value per line, "unknown" when a
# check can't run. references/recommendations.md turns these facts into a personal protection plan.
# Windows: machine-check.ps1.
set -u
export LC_ALL=C
kv() { printf '%s=%s\n' "$1" "${2:-unknown}"; }
has() { command -v "$1" >/dev/null 2>&1; }
OS=$(uname -s)

# --- hardware and OS
if [ "$OS" = Darwin ]; then
  kv os "macos $(sw_vers -productVersion 2>/dev/null)"
  kv ram_gb "$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1073741824 ))"
  if [ "$(uname -m)" = arm64 ]; then kv arch apple-silicon; kv key_store secure-enclave
  else kv arch x86_64
    system_profiler SPiBridgeDataType 2>/dev/null | grep -q 'T2' && kv key_store secure-enclave || kv key_store none
  fi
else
  kv os "linux $(. /etc/os-release 2>/dev/null && echo "${ID:-unknown}-${VERSION_ID:-}")"
  kv ram_gb "$(awk '/MemTotal/ {print int($2/1048576)}' /proc/meminfo 2>/dev/null)"
  kv arch "$(uname -m)"
  [ -e /sys/class/tpm/tpm0 ] && kv key_store tpm || kv key_store none
fi
kv disk_free_gb "$(df -Pk "$HOME" 2>/dev/null | awk 'NR==2 {print int($4/1048576)}')"

# --- OS patches
if [ "$OS" = Darwin ]; then
  SU=/Library/Preferences/com.apple.SoftwareUpdate
  kv os_updates_pending "$(defaults read $SU LastRecommendedUpdatesAvailable 2>/dev/null)"
  a=$(defaults read $SU AutomaticallyInstallMacOSUpdates 2>/dev/null); [ "$a" = 1 ] && kv auto_updates on || { [ "$a" = 0 ] && kv auto_updates off || kv auto_updates unknown; }
elif has apt; then
  kv os_updates_pending "$(apt list --upgradable 2>/dev/null | grep -c upgradable)"
  [ -f /etc/apt/apt.conf.d/20auto-upgrades ] && grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades && kv auto_updates on || kv auto_updates off
else kv os_updates_pending unknown; kv auto_updates unknown; fi

# --- disk and boot
if [ "$OS" = Darwin ]; then
  fdesetup status 2>/dev/null | grep -q 'On' && kv disk_encryption on || kv disk_encryption off
  csrutil status 2>/dev/null | grep -q enabled && kv sip on || kv sip off
  spctl --status 2>/dev/null | grep -q enabled && kv gatekeeper on || kv gatekeeper off
  kv secure_boot unknown
else
  lsblk -o TYPE 2>/dev/null | grep -q crypt && kv disk_encryption on || kv disk_encryption off
  kv sip n/a; kv gatekeeper n/a
  if has mokutil; then mokutil --sb-state 2>/dev/null | grep -q enabled && kv secure_boot on || kv secure_boot off; else kv secure_boot unknown; fi
fi

# --- network exposure
if [ "$OS" = Darwin ]; then
  FW=/usr/libexec/ApplicationFirewall/socketfilterfw
  $FW --getglobalstate 2>/dev/null | grep -q enabled && kv firewall on || kv firewall off
  $FW --getstealthmode 2>/dev/null | grep -qE 'is on|enabled' && kv stealth_mode on || kv stealth_mode off
  LISTEN=$(netstat -anp tcp 2>/dev/null | awk '$NF=="LISTEN" {print $4}')
else
  { systemctl is-active -q ufw 2>/dev/null || systemctl is-active -q firewalld 2>/dev/null; } && kv firewall on || kv firewall off
  kv stealth_mode n/a
  LISTEN=$(ss -tln 2>/dev/null | awk 'NR>1 {print $4}')
fi
echo "$LISTEN" | grep -qE '[.:]22$' && kv remote_login on || kv remote_login off
echo "$LISTEN" | grep -qE '[.:](5900|3389)$' && kv screen_sharing on || kv screen_sharing off

# --- account
id -Gn 2>/dev/null | tr ' ' '\n' | grep -qxE 'admin|sudo|wheel' && kv admin_user yes || kv admin_user no
if [ "$OS" = Darwin ]; then
  s=$(sysadminctl -screenLock status 2>&1 | sed -n 's/.*screenLock delay is \(.*\)$/\1/p'); kv screen_lock "${s:-unknown}"
else kv screen_lock unknown; fi

# --- backups
if [ "$OS" = Darwin ]; then
  tmutil destinationinfo 2>/dev/null | grep -q '^Name' && kv backup time-machine || kv backup none
else
  { has restic || has borg || has deja-dup || has timeshift; } && kv backup tool-installed || kv backup unknown
fi

# --- developer tools
c=""; for t in orbstack docker podman colima; do has $t && c="$c,$t"; done; [ -d /Applications/OrbStack.app ] && case $c in *orbstack*) ;; *) c="$c,orbstack";; esac
c=${c#,}; kv containers "${c:-none}"
e=""; for app in Code Cursor; do
  if [ "$OS" = Darwin ]; then f="$HOME/Library/Application Support/$app/User/settings.json"; else f="$HOME/.config/$app/User/settings.json"; fi
  [ -d "$(dirname "$f")" ] && e="$e,$app"
  [ -f "$f" ] && grep -qE '"security\.workspace\.trust\.enabled" *: *false' "$f" && kv "workspace_trust_${app}" off
done
e=${e#,}; kv editors "${e:-none}"
grep -qsE '"security\.workspace\.trust\.enabled" *: *false' "$HOME/Library/Application Support/Code/User/settings.json" "$HOME/.config/Code/User/settings.json" "$HOME/Library/Application Support/Cursor/User/settings.json" "$HOME/.config/Cursor/User/settings.json" && kv workspace_trust off || kv workspace_trust on
if has node; then
  v=$(node -v 2>/dev/null | tr -d v); kv node_version "$v"; m=${v%%.*}
  # Supported LTS lines as of late 2026: 22, 24 (26 becomes LTS in Oct 2026). Odd majors are short-lived.
  if [ "$m" -lt 22 ] || [ $((m % 2)) -eq 1 ]; then kv node_supported no; else kv node_supported yes; fi
else kv node_version none; kv node_supported n/a; fi
mgr=""; for t in nvm fnm volta mise asdf n; do { has $t || [ -d "$HOME/.$t" ]; } && mgr="$mgr,$t"; done; mgr=${mgr#,}; kv node_manager "${mgr:-none}"
if has npm; then
  kv npm_global_packages "$(npm ls -g --depth=0 --parseable 2>/dev/null | tail -n +2 | grep -c .)"
  kv npm_ignore_scripts "$(npm config get ignore-scripts 2>/dev/null)"
else kv npm_global_packages n/a; kv npm_ignore_scripts n/a; fi

# --- git and GitHub
h=$(git config --global --get-all credential.helper 2>/dev/null | tr '\n' ',' ); h=${h%,}; kv git_credential_helper "${h:-none}"
[ -f "$HOME/.git-credentials" ] && kv git_plaintext_credentials yes || kv git_plaintext_credentials no
kv commit_signing "$(git config --global commit.gpgsign 2>/dev/null || echo false)"
kv git_hooks_path "$(git config --global core.hooksPath 2>/dev/null || echo default)"
k=plain-file
ls "$HOME"/.ssh/*.pub >/dev/null 2>&1 && grep -qs '^sk-' "$HOME"/.ssh/*.pub && k=fido
case "${SSH_AUTH_SOCK:-}" in *Secretive*) k=secretive;; esac
[ -d "$HOME/Library/Containers/com.maxgoedjen.Secretive.SecretAgent" ] && k=secretive
ls "$HOME"/.ssh/id_* >/dev/null 2>&1 || [ "$k" != plain-file ] || k=none
kv ssh_key "$k"
kv ssh_private_key_files "$(find "$HOME/.ssh" -maxdepth 1 -type f -name 'id_*' ! -name '*.pub' 2>/dev/null | grep -c .)"
if has gh && gh auth status >/dev/null 2>&1; then
  sc=$(gh auth status 2>&1 | sed -n "s/.*Token scopes: //p" | tr -d "' " | head -1); kv gh_scopes "$sc"
  b=""; for s in admin:org delete_repo admin:enterprise; do case ",$sc," in *",$s,"*) b="$b,$s";; esac; done; b=${b#,}; kv gh_broad_scopes "${b:-none}"
else kv gh_scopes not-logged-in; kv gh_broad_scopes none; fi

# --- secrets on disk (counts only, never contents)
P='-path */Library -prune -o -path */node_modules -prune -o -path */.git -prune -o -path */.Trash -prune -o'
kv env_files "$(eval find "\"$HOME\"" -maxdepth 6 $P -type f \\\( -name .env -o -name '.env.*' \\\) ! -name '.env.example' ! -name '.env.sample' -print 2>/dev/null | grep -c .)"
kv private_key_files "$(eval find "\"$HOME\"" -maxdepth 6 $P -type f \\\( -name '*.pem' -o -name '*.key' -o -name '*.p12' \\\) -print 2>/dev/null | grep -c .)"
cl=""; [ -f "$HOME/.aws/credentials" ] && cl="$cl,aws"; [ -d "$HOME/.config/gcloud" ] && cl="$cl,gcloud"; [ -d "$HOME/.azure" ] && cl="$cl,azure"
grep -qs '_authToken' "$HOME/.npmrc" && cl="$cl,npm-token"; cl=${cl#,}; kv cloud_credentials "${cl:-none}"
exit 0
