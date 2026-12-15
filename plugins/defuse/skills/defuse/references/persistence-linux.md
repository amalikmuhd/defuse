# Linux: read-only checks

Set `SINCE` (e.g. `2026-05-01`). Nothing here changes the system. Commands that can show tokens (process command lines, shell history) are piped through `scripts/redact.sh`; keep it that way.

## Processes and network
```bash
ps -eo pid,ppid,user,lstart,args | grep -Ei 'node|bun|deno|python' | grep -v grep | scripts/redact.sh
ps -eo pid,ppid,args | grep -E "_V=|global\\.[io]=|node -e" | grep -v grep | scripts/redact.sh
ss -tnp state established 2>/dev/null | grep -Ei 'node|bun|python'
ss -tnp 2>/dev/null | grep 198.105.127.210
```

## Persistence
```bash
crontab -l 2>/dev/null; ls -la /etc/cron.* /var/spool/cron 2>/dev/null
systemctl --user list-unit-files --state=enabled 2>/dev/null
find ~/.config/systemd/user /etc/systemd/system -newermt "$SINCE" -type f 2>/dev/null
ls -la ~/.config/autostart 2>/dev/null; find ~/.config/autostart -newermt "$SINCE" 2>/dev/null
find ~ -maxdepth 1 -name '.*' -type f -newermt "$SINCE"     # .bashrc, .profile, .zshrc
grep -nE 'node -e|curl .*\| *(ba)?sh|base64 -d' ~/.bashrc ~/.profile ~/.zshrc 2>/dev/null
```

## How it got in
```bash
grep -nE 'npm (i|install|run)|pnpm|yarn|bun (i|install|run)|git clone' ~/.bash_history ~/.zsh_history 2>/dev/null | tail -50 | scripts/redact.sh
ls -la "$(npm root -g 2>/dev/null)" 2>/dev/null
ls -lt ~/.vscode/extensions ~/.vscode-server/extensions ~/.cursor/extensions 2>/dev/null | head -30
```

## Risky files and credentials
```bash
find ~ \( -name node_modules -o -name .git \) -prune -o -type f \
  \( -name '*.pem' -o -name '*.key' -o -name 'id_*' -o -name '*credentials*' -o -name '.env' -o -name '.env.*' \) -print 2>/dev/null
git config --show-origin --get-all credential.helper; cat ~/.git-credentials 2>/dev/null | sed 's/:[^@]*@/:***@/'
gh auth status; ls -la ~/.ssh
```
`~/.git-credentials` stores tokens in plain text: remove it after rotation (ask first).
