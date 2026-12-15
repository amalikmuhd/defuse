# Windows: read-only checks (PowerShell)

Set `$since = Get-Date '2026-05-01'`. Nothing here changes the system. Commands that can show tokens (process command lines, history) are piped through `scripts/redact.ps1`; keep it that way.

## Processes and network
```powershell
Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'node|bun|python' } |
  Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine | Format-List | Out-String -Stream | & scripts/redact.ps1
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "_V'|global\.[io]=|node(\.exe)? -e" } |
  Select-Object ProcessId, CommandLine | Out-String -Stream | & scripts/redact.ps1
Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -eq '198.105.127.210' }
Get-NetTCPConnection -State Established | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  if ($p.Name -match 'node|bun|python') { "$($p.Name) $($_.RemoteAddress):$($_.RemotePort)" } }
```

## Persistence
```powershell
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -ErrorAction SilentlyContinue
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" |
  Where-Object LastWriteTime -gt $since
Get-ScheduledTask | Where-Object { $_.Actions.Execute -match 'node|wscript|cscript|powershell|cmd' } |
  Select-Object TaskName, TaskPath, @{n='Exec';e={$_.Actions.Execute + ' ' + $_.Actions.Arguments}}
Get-ChildItem $env:APPDATA, $env:LOCALAPPDATA -Directory | Where-Object CreationTime -gt $since
```

## How it got in
```powershell
Get-Content (Get-PSReadLineOption).HistorySavePath | Select-String 'npm (i|install|run)|pnpm|yarn|bun |git clone' | Select-Object -Last 50 | Out-String -Stream | & scripts/redact.ps1
npm ls -g --depth=0 2>$null
Get-ChildItem "$env:USERPROFILE\.vscode\extensions", "$env:USERPROFILE\.cursor\extensions" -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object -First 30 Name, LastWriteTime
```

## Credentials
```powershell
git config --show-origin --get-all credential.helper   # "manager" = Git Credential Manager
cmdkey /list | Select-String github
gh auth status
Get-ChildItem "$env:USERPROFILE\.ssh" -ErrorAction SilentlyContinue
```
Git Credential Manager keeps the GitHub token in Windows Credential Manager. After rotation remove it with `cmdkey /delete:git:https://github.com` (ask first).
