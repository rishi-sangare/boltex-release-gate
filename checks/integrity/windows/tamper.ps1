# install.ps1 tamper test, for a throwaway GitHub Actions Windows runner ONLY.
# It edits the hosts file and the machine trust store, and undoes both at the end.
#
#   -Version   release under test        -Release  folder with that release's assets
#   -Minisign  minisign-0.12-win64.zip   -Out      folder for logs and cases.jsonl
#
# github.com is pointed at 127.0.0.1, where a local HTTPS mirror (checks/integrity/docker/mirror.py,
# port 18560, reached through a netsh portproxy on 443) serves the genuine SHA256SUMS, .minisig and
# .sig plus a genuine or tampered installer. The published install.ps1 runs unmodified, with
# $env:BOLT_VERSION pinned. Start-Process is shadowed by a function that records the call and
# refuses, so the control run proves it got past verification without installing anything.
param(
  [Parameter(Mandatory)] [string]$Version,
  [Parameter(Mandatory)] [string]$Release,
  [Parameter(Mandatory)] [string]$Minisign,
  [Parameter(Mandatory)] [string]$Out,
  [string]$Python = "python"
)
$ErrorActionPreference = "Stop"
$Asset = "Bolt-Enterprise-$Version-x86_64-pc-windows-msvc.exe"
$Port = 18560
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Pki = Join-Path $env:RUNNER_TEMP "tamper-pki"
New-Item -ItemType Directory -Force -Path $Pki | Out-Null
$OpenSsl = "C:\Program Files\Git\usr\bin\openssl.exe"
& $OpenSsl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=tamper-test CA" -keyout "$Pki\ca.key" -out "$Pki\ca.pem" 2>$null
& $OpenSsl req -newkey rsa:2048 -nodes -subj "/CN=github.com" -keyout "$Pki\srv.key" -out "$Pki\srv.csr" 2>$null
Set-Content -Path "$Pki\ext" -Value "subjectAltName=DNS:github.com" -Encoding ascii
& $OpenSsl x509 -req -in "$Pki\srv.csr" -CA "$Pki\ca.pem" -CAkey "$Pki\ca.key" -CAcreateserial -days 1 -extfile "$Pki\ext" -out "$Pki\srv.pem" 2>$null
$ca = Import-Certificate -FilePath "$Pki\ca.pem" -CertStoreLocation Cert:\LocalMachine\Root
$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$HostsBackup = Get-Content $HostsFile -Raw
Add-Content -Path $HostsFile -Value "`r`n127.0.0.1 github.com" -Encoding ascii
netsh interface portproxy add v4tov4 listenaddress=127.0.0.1 listenport=443 connectaddress=127.0.0.1 connectport=$Port | Out-Null
ipconfig /flushdns | Out-Null

function Flip([string]$Path) {
  $fs = [System.IO.File]::Open($Path, 'Open', 'ReadWrite')
  try { $off = [int64]($fs.Length / 2); $fs.Seek($off, 'Begin') | Out-Null; $b = $fs.ReadByte()
        $fs.Seek($off, 'Begin') | Out-Null; $fs.WriteByte($b -bxor 1) } finally { $fs.Close() }
  return $off
}

$cases = @("control", "tampered-asset", "tampered-asset-and-sums", "withheld-sums-signature")
try {
  foreach ($case in $cases) {
    $M = Join-Path $env:RUNNER_TEMP "m-$case"
    $D = Join-Path $M "SparcleHQ\sparcle.app\releases\download\v$Version"
    $MS = Join-Path $M "jedisct1\minisign\releases\download\0.12"
    New-Item -ItemType Directory -Force -Path $D, $MS | Out-Null
    Copy-Item $Minisign $MS
    foreach ($n in @("SHA256SUMS", "SHA256SUMS.minisig", $Asset, "$Asset.sig")) { Copy-Item (Join-Path $Release $n) $D }
    $off = ""
    switch ($case) {
      "tampered-asset" { $off = Flip (Join-Path $D $Asset) }
      "tampered-asset-and-sums" {
        $off = Flip (Join-Path $D $Asset)
        $h = (Get-FileHash (Join-Path $D $Asset) -Algorithm SHA256).Hash.ToLower()
        $lines = Get-Content (Join-Path $Release "SHA256SUMS") | ForEach-Object {
          $p = $_ -split '\s+'; if ($p[1] -eq $Asset) { "$h  $Asset" } else { $_ } }
        [System.IO.File]::WriteAllText((Join-Path $D "SHA256SUMS"), (($lines -join "`n") + "`n"))
      }
      "withheld-sums-signature" { Remove-Item (Join-Path $D "SHA256SUMS.minisig") }
    }
    $srv = Start-Process -FilePath $Python -ArgumentList @("-I", "$PSScriptRoot\..\docker\mirror.py", $M, $Port, "$Pki\srv.pem", "$Pki\srv.key") `
      -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $Out "install.ps1.$case.mirror.log")
    Start-Sleep -Seconds 2
    $cache = Join-Path $env:RUNNER_TEMP "bolt-cache-$case"
    $marker = Join-Path $Out "install.ps1.$case.start-process.txt"
    $log = Join-Path $Out "install.ps1.$case.log"
    $inner = @"
function Start-Process { param([Parameter(ValueFromRemainingArguments=`$true)]`$Rest)
  Add-Content -Path '$marker' -Value ("Start-Process " + (`$Rest -join ' ')); throw 'blocked by tamper test: nothing is installed' }
`$env:BOLT_VERSION = '$Version'; `$env:BOLT_INSTALLER_CACHE_DIR = '$cache'
& '$Release\install.ps1'
exit `$LASTEXITCODE
"@
    $t0 = Get-Date
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $inner *> $log
    $rc = $LASTEXITCODE
    $secs = [int]((Get-Date) - $t0).TotalSeconds
    Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue
    $text = Get-Content $log -Raw
    $tried = (Test-Path $marker) -and ((Get-Content $marker -Raw) -match [regex]::Escape($Asset))
    $left = [bool](Get-ChildItem -Path $cache -Recurse -Filter $Asset -ErrorAction SilentlyContinue)
    $row = [ordered]@{
      script = "install.ps1"; case = $case; asset = $Asset; flipped_offset = "$off"; exit = $rc; seconds = $secs
      verified_line = $(if ($text -match "Verified $([regex]::Escape($Asset))") { "yes" } else { "no" })
      checksum_failed_line = $(if ($text -match "Integrity check FAILED") { "yes" } else { "no" })
      signature_failed_line = $(if ($text -match "Signature verification FAILED") { "yes" } else { "no" })
      refused_line = $(if ($text -match "Refusing to install") { "yes" } else { "no" })
      reached_install_step = $(if ($tried) { "yes" } else { "no" })
      installer_launch_attempted = $(if ($tried) { "yes" } else { "no" })
      dpkg_install_attempted = "n/a"
      cli_installed = "no"
      download_left_in_cache = $(if ($left) { "yes" } else { "no" })
      sudo_calls = 0
    }
    Add-Content -Path (Join-Path $Out "cases.jsonl") -Value ($row | ConvertTo-Json -Compress)
  }
} finally {
  netsh interface portproxy delete v4tov4 listenaddress=127.0.0.1 listenport=443 | Out-Null
  [System.IO.File]::WriteAllText($HostsFile, $HostsBackup)
  ipconfig /flushdns | Out-Null
  Remove-Item -Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)" -ErrorAction SilentlyContinue
}
