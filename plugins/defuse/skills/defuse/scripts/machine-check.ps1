# Defuse machine check (Windows). READ-ONLY: changes nothing, needs no admin rights, never prints
# secrets, only facts and counts. Output: key=value per line, "unknown" when a check can't run.
# Same keys as machine-check.sh; references/recommendations.md turns them into a protection plan.
$ErrorActionPreference = 'SilentlyContinue'
function kv($k, $v) { if ($null -eq $v -or "$v" -eq '') { $v = 'unknown' }; Write-Output "$k=$v" }
function has($c) { [bool](Get-Command $c -ErrorAction SilentlyContinue) }
function try-get([scriptblock]$b) { try { & $b } catch { $null } }

$os = Get-CimInstance Win32_OperatingSystem
kv os "windows $($os.Version)"
kv ram_gb ([int]((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB))
kv arch $env:PROCESSOR_ARCHITECTURE.ToLower()
$tpm = try-get { (Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm).SpecVersion }
kv key_store $(if ($tpm) { 'tpm' } else { 'unknown' })
$drive = Get-PSDrive ($env:USERPROFILE.Substring(0,1))
kv disk_free_gb ([int]($drive.Free / 1GB))

$last = try-get { (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn }
kv os_updates_pending $(if ($last) { "last-installed-$([int]((Get-Date) - $last).TotalDays)-days-ago" } else { 'unknown' })
$au = try-get { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU').NoAutoUpdate }
kv auto_updates $(if ($au -eq 1) { 'off' } else { 'on' })

$bl = try-get { (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus }
kv disk_encryption $(if ($bl -eq 'On' -or $bl -eq 1) { 'on' } elseif ($null -ne $bl) { 'off' } else { 'unknown' })
kv sip n/a
$ss = try-get { (Get-MpComputerStatus).RealTimeProtectionEnabled }
kv gatekeeper $(if ($ss) { 'on' } elseif ($null -ne $ss) { 'off' } else { 'unknown' })  # Defender real-time protection
$sb = try-get { Confirm-SecureBootUEFI }
kv secure_boot $(if ($sb -eq $true) { 'on' } elseif ($sb -eq $false) { 'off' } else { 'unknown' })

$fw = try-get { Get-NetFirewallProfile | Where-Object { -not $_.Enabled } }
kv firewall $(if ($fw) { 'off' } else { 'on' })
kv stealth_mode n/a
$sshd = try-get { (Get-Service sshd).Status }
kv remote_login $(if ($sshd -eq 'Running') { 'on' } else { 'off' })
$rdp = try-get { (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections }
kv screen_sharing $(if ($rdp -eq 0) { 'on' } else { 'off' })

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
  ((whoami /groups) -match 'S-1-5-32-544')
kv admin_user $(if ($admin) { 'yes' } else { 'no' })
$lock = try-get { (Get-ItemProperty 'HKCU:\Control Panel\Desktop').ScreenSaveTimeOut }
kv screen_lock $(if ($lock) { "$lock seconds" } else { 'unknown' })
$fh = try-get { Get-CimInstance -Namespace root/Microsoft/Windows/FileHistory -ClassName MSFT_FhConfigInfo }
kv backup $(if ($fh) { 'file-history' } else { 'unknown' })

$c = @('docker','podman','wsl') | Where-Object { has $_ }
kv containers $(if ($c) { $c -join ',' } else { 'none' })
$editors = @(); $trustOff = $false
foreach ($app in 'Code','Cursor') {
  $f = Join-Path $env:APPDATA "$app\User\settings.json"
  if (Test-Path (Split-Path $f)) { $editors += $app }
  if ((Test-Path $f) -and ((Get-Content $f -Raw) -match '"security\.workspace\.trust\.enabled"\s*:\s*false')) { $trustOff = $true }
}
kv editors $(if ($editors) { $editors -join ',' } else { 'none' })
kv workspace_trust $(if ($trustOff) { 'off' } else { 'on' })
if (has node) {
  $v = (node -v).TrimStart('v'); kv node_version $v; $m = [int]($v.Split('.')[0])
  kv node_supported $(if ($m -lt 22 -or $m % 2 -eq 1) { 'no' } else { 'yes' })
} else { kv node_version none; kv node_supported n/a }
$mgr = @('nvm','fnm','volta','mise') | Where-Object { has $_ }
kv node_manager $(if ($mgr) { $mgr -join ',' } else { 'none' })
if (has npm) {
  kv npm_global_packages ((npm ls -g --depth=0 --parseable 2>$null | Select-Object -Skip 1 | Measure-Object).Count)
  kv npm_ignore_scripts (npm config get ignore-scripts 2>$null)
} else { kv npm_global_packages n/a; kv npm_ignore_scripts n/a }

$h = (git config --global --get-all credential.helper 2>$null) -join ','
kv git_credential_helper $(if ($h) { $h } else { 'none' })
kv git_plaintext_credentials $(if (Test-Path "$env:USERPROFILE\.git-credentials") { 'yes' } else { 'no' })
$gs = git config --global commit.gpgsign 2>$null; kv commit_signing $(if ($gs) { $gs } else { 'false' })
$hp = git config --global core.hooksPath 2>$null; kv git_hooks_path $(if ($hp) { $hp } else { 'default' })
$ssh = "$env:USERPROFILE\.ssh"
$priv = @(Get-ChildItem $ssh -Filter 'id_*' -File | Where-Object { $_.Extension -ne '.pub' })
$k = if (Get-ChildItem $ssh -Filter '*.pub' -File | Select-String -Pattern '^sk-' -Quiet) { 'fido' } elseif ($priv.Count) { 'plain-file' } else { 'none' }
kv ssh_key $k
kv ssh_private_key_files $priv.Count
if ((has gh) -and (gh auth status 2>&1 | Select-String 'Logged in')) {
  $sc = ((gh auth status 2>&1 | Select-String 'Token scopes:' | Select-Object -First 1).ToString() -replace '.*Token scopes:\s*','' -replace "['\s]",'')
  kv gh_scopes $sc
  $b = @('admin:org','delete_repo','admin:enterprise') | Where-Object { ",$sc," -like "*,$_,*" }
  kv gh_broad_scopes $(if ($b) { $b -join ',' } else { 'none' })
} else { kv gh_scopes not-logged-in; kv gh_broad_scopes none }

$skip = '\\(AppData|node_modules|\.git)\\'
$files = Get-ChildItem $env:USERPROFILE -Recurse -Depth 6 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch $skip }
kv env_files @($files | Where-Object { $_.Name -eq '.env' -or ($_.Name -like '.env.*' -and $_.Name -notin '.env.example','.env.sample') }).Count
kv private_key_files @($files | Where-Object { $_.Extension -in '.pem','.key','.p12','.ppk' }).Count
$cl = @(); if (Test-Path "$env:USERPROFILE\.aws\credentials") { $cl += 'aws' }; if (Test-Path "$env:APPDATA\gcloud") { $cl += 'gcloud' }
if (Test-Path "$env:USERPROFILE\.azure") { $cl += 'azure' }
if ((Test-Path "$env:USERPROFILE\.npmrc") -and (Select-String -Path "$env:USERPROFILE\.npmrc" -Pattern '_authToken' -Quiet)) { $cl += 'npm-token' }
kv cloud_credentials $(if ($cl) { $cl -join ',' } else { 'none' })
exit 0
