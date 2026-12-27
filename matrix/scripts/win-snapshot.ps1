# Read-only snapshot of Windows state an installer can leave behind. Prints one JSON
# object {category: [{key: ...}, ...]} on stdout, nothing else. Called by
# matrix/snapshot.py; the output can name certificates, so it is never logged.
#
# Root stores are listed in full (every thumbprint), so the before/after diff finds a
# new root certificate whatever its subject says.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$ours = '(?i)(sparcle|boltex|bolt[-_ .]?enterprise|bolt-api|bolt-cli|app\.sparcle|\\Bolt\\|^Bolt$)'

function Item($key, $extra) {
  $h = [ordered]@{ key = [string]$key }
  if ($extra) { foreach ($k in $extra.Keys) { $h[$k] = [string]$extra[$k] } }
  return $h
}

$out = [ordered]@{}

# Trusted roots, machine and user. Full lists.
$certs = @()
foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root', 'Cert:\LocalMachine\AuthRoot')) {
  Get-ChildItem $store | ForEach-Object {
    $certs += (Item "${store}:$($_.Thumbprint)" @{ subject = $_.Subject; not_after = $_.NotAfter.ToString('s') })
  }
}
$out.root_certs = $certs

# Services whose name, display name or binary path is ours.
$out.services = @(Get-CimInstance Win32_Service | Where-Object {
    "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $ours
  } | ForEach-Object { Item "service:$($_.Name)" @{ path = $_.PathName; start = $_.StartMode } })

# Scheduled tasks whose name, path or action is ours.
$out.scheduled_tasks = @(Get-ScheduledTask | Where-Object {
    $acts = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' '
    "$($_.TaskPath)$($_.TaskName) $acts" -match $ours
  } | ForEach-Object { Item "task:$($_.TaskPath)$($_.TaskName)" $null })

# Run / RunOnce entries.
$run = @()
foreach ($k in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
  $p = Get-ItemProperty -Path $k
  if ($p) {
    foreach ($prop in $p.PSObject.Properties) {
      if ($prop.Name -like 'PS*') { continue }
      if ("$($prop.Name) $($prop.Value)" -match $ours) { $run += (Item "$k\$($prop.Name)" @{ value = $prop.Value }) }
    }
  }
}
$out.run_keys = $run

# Add/Remove Programs entries.
$un = @()
foreach ($root in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
                    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
                    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
  Get-ChildItem $root | ForEach-Object {
    $e = Get-ItemProperty $_.PSPath
    if ("$($e.DisplayName) $($e.Publisher) $($e.InstallLocation)" -match $ours) {
      $un += (Item "$root\$($_.PSChildName)" @{ name = $e.DisplayName; version = $e.DisplayVersion;
                                                 location = $e.InstallLocation; uninstall = $e.UninstallString })
    }
  }
}
$out.uninstall_entries = $un

# URL protocol handlers: any class key with a "URL Protocol" value whose command is ours.
$proto = @()
foreach ($root in @('Registry::HKEY_CURRENT_USER\Software\Classes', 'Registry::HKEY_LOCAL_MACHINE\Software\Classes')) {
  Get-ChildItem $root | Where-Object { $_.GetValue('URL Protocol') -ne $null } | ForEach-Object {
    $cmd = (Get-ItemProperty "$($_.PSPath)\shell\open\command").'(default)'
    if ("$($_.PSChildName) $cmd" -match $ours) { $proto += (Item "$root\$($_.PSChildName)" @{ command = $cmd }) }
  }
}
$out.protocol_handlers = $proto

# Other registry keys named for the app.
$keys = @()
foreach ($root in @('HKCU:\Software', 'HKLM:\Software', 'HKLM:\Software\WOW6432Node')) {
  Get-ChildItem $root | Where-Object { $_.PSChildName -match $ours } | ForEach-Object { $keys += (Item $_.Name $null) }
}
$out.registry_keys = $keys

# Firewall rules.
$out.firewall_rules = @(Get-NetFirewallRule | Where-Object { "$($_.DisplayName) $($_.Name)" -match $ours } |
  ForEach-Object { Item "fw:$($_.Name)" @{ display = $_.DisplayName } })

# Running processes that are ours (should be none after uninstall).
$out.processes = @(Get-Process | Where-Object { $_.Path -match $ours -or $_.Name -in @('bolt', 'bolt-api') } |
  ForEach-Object { Item "proc:$($_.Name):$($_.Path)" $null })

$out | ConvertTo-Json -Depth 5 -Compress
