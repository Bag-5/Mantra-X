<#
.SYNOPSIS
  Installs the Mantra-X Windows service with NSSM.
.DESCRIPTION
  Registers MantraXApi (frozen backend, http://127.0.0.1:8123).
  Writable state (.env, data\mantra_x.db, logs) lives in
  %ProgramData%\Mantra-X and is never touched by this script beyond
  creating the folder. On first install a template .env is copied there
  for the user to fill in - real keys are never bundled.
  Must run elevated. NSSM goes in tools\ (gitignored, machine-specific).
#>
[CmdletBinding()]
param(
    [string]$BaseDir = (Resolve-Path "$PSScriptRoot\..\..").Path,
    [string]$Nssm = "$PSScriptRoot\tools\nssm.exe"
)
$ErrorActionPreference = "Stop"

if (-not (Test-Path $Nssm)) {
    throw "NSSM not found at $Nssm. Download nssm-2.24.zip from https://nssm.cc and copy win64\nssm.exe into tools\."
}
# Installed layout puts the frozen folder at {app}\backend; dev layout keeps
# it under packaging\dist. Accept either.
$exe = Join-Path $BaseDir "backend\mantra-x-api.exe"
if (-not (Test-Path $exe)) {
    $exe = Join-Path $BaseDir "packaging\dist\mantra-x-api\mantra-x-api.exe"
}
if (-not (Test-Path $exe)) {
    throw "Frozen backend not found. Run packaging\build_backend.ps1 first (dev) or reinstall (installed layout)."
}
if (Get-NetTCPConnection -State Listen -LocalPort 8123 -ErrorAction SilentlyContinue) {
    throw "Port 8123 is already in use. Stop that process or change APP_PORT in .env."
}

$dataDir = Join-Path $env:ProgramData "Mantra-X"
$logDir = Join-Path $dataDir "logs"
New-Item -ItemType Directory -Force $logDir, (Join-Path $dataDir "data") | Out-Null

$envFile = Join-Path $dataDir ".env"
if (-not (Test-Path $envFile)) {
    $template = @(
        (Join-Path $BaseDir ".env.example"),
        (Join-Path $BaseDir "backend\.env.example")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $template) { throw "No .env.example template found under $BaseDir - cannot create $envFile." }
    Copy-Item $template $envFile
    Write-Host "Created template config at $envFile - fill in your API keys, then restart the service."
}

function Remove-ServiceIfPresent {
    param([string]$Name)
    if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
        & $Nssm stop $Name 2>$null | Out-Null
        & $Nssm remove $Name confirm | Out-Null
        Start-Sleep -Seconds 1
    }
}

Remove-ServiceIfPresent "MantraXApi"
& $Nssm install MantraXApi $exe | Out-Null
& $Nssm set MantraXApi DisplayName "Mantra-X API" | Out-Null
& $Nssm set MantraXApi Description "Mantra-X hybrid phishing detection service (127.0.0.1:8123)." | Out-Null
& $Nssm set MantraXApi AppDirectory (Split-Path $exe) | Out-Null
& $Nssm set MantraXApi AppStdout (Join-Path $logDir "api.log") | Out-Null
& $Nssm set MantraXApi AppStderr (Join-Path $logDir "api.log") | Out-Null
& $Nssm set MantraXApi AppRotateFiles 1 | Out-Null
& $Nssm set MantraXApi AppRotateBytes 10485760 | Out-Null
& $Nssm set MantraXApi Start SERVICE_AUTO_START | Out-Null
& $Nssm set MantraXApi AppExit Default Restart | Out-Null
& $Nssm set MantraXApi AppRestartDelay 10000 | Out-Null
& $Nssm set MantraXApi AppEnvironmentExtra "MANTRAX_DATA_DIR=$dataDir" | Out-Null
& $Nssm start MantraXApi | Out-Null

Write-Host "Service installed. Status:"
Get-Service MantraXApi | Format-Table Name, Status -AutoSize
Write-Host "Dashboard: http://localhost:8123"
