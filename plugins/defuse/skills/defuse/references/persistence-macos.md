# macOS: read-only checks

Set `SINCE` to a date before the suspected infection (for example `2026-05-01`). Nothing here changes the system. Commands that can show tokens (process command lines, shell history) are piped through `scripts/redact.sh`; keep it that way.

## Processes and network
```bash
ps -axo pid,ppid,user,lstart,command | grep -Ei 'node|bun|deno|python|osascript' | grep -v grep | scripts/redact.sh
ps -axo pid,command | grep -E "_V=|global\\.[io]=|node -e" | grep -v grep | scripts/redact.sh
lsof -nP -iTCP -sTCP:ESTABLISHED | grep -Ei 'node|bun|python'
lsof -nP -i | grep -E '198\.105\.127\.210'
```
A detached `node -e …` whose parent is `1` (launchd), or any connection to the C2 IP, means an active infection. **Don't kill it yet:** note the PID, command and parent, then ask.

## Persistence
```bash
ls -laT ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null
find ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons -newermt "$SINCE" 2>/dev/null
grep -rlE 'node|8-[0-9]{4}|_V' ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null
crontab -l 2>/dev/null
osascript -e 'tell application "System Events" to get the name of every login item'
sfltool dumpbtm 2>/dev/null | grep -iE 'node|unknown' | head   # background items (may need sudo)
find ~ -maxdepth 1 -name '.*' -type f -newermt "$SINCE"          # .zshrc/.zprofile/.bash_profile edits
find ~/Library/Application\ Support -maxdepth 1 -newermt "$SINCE"
```

## How it got in
```bash
cat ~/.zsh_history ~/.bash_history 2>/dev/null | grep -nE 'npm (i|install|run)|pnpm|yarn|bun (i|install|run)|git clone' | tail -50 | scripts/redact.sh
ls -la "$(npm root -g 2>/dev/null)" 2>/dev/null
ls -lt ~/.vscode/extensions ~/.cursor/extensions 2>/dev/null | head -30
```

## Risky files
```bash
find ~ \( -path ~/Library -o -name node_modules -o -name .git \) -prune -o -type f \
  \( -name '*.pem' -o -name '*.key' -o -name 'id_*' -o -name '*accessKeys*.csv' -o -name '*credentials*' -o -name '.env' -o -name '.env.*' -o -name '*.command' \) -print 2>/dev/null
spctl --status        # should be "assessments enabled"
```

## Git credentials on this machine
```bash
git config --show-origin --get-all credential.helper
gh auth status
ls -la ~/.ssh
```
`osxkeychain` stores a GitHub token in Keychain. After rotation, remove it: `printf 'protocol=https\nhost=github.com\n\n' | git credential-osxkeychain erase` (ask first).
