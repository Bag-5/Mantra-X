<#
.SYNOPSIS
  Freezes the Mantra-X backend into packaging\dist\mantra-x-api\ with PyInstaller.
.DESCRIPTION
  One-folder build so models\ and static\ ship beside the exe.
  Requires the project .venv. Output is gitignored (build artefact).
#>
$ErrorActionPreference = "Stop"
$Root = Resolve-Path "$PSScriptRoot\.."
$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) { throw "Project venv not found at $Python" }

& $Python -m pip install --quiet pyinstaller
& $Python -m PyInstaller --noconfirm --clean --onedir --name mantra-x-api `
    --distpath "$PSScriptRoot\dist" --workpath "$PSScriptRoot\build" `
    --specpath "$PSScriptRoot" `
    --add-data "$Root\models;models" `
    --add-data "$Root\static;static" `
    --collect-submodules app `
    --collect-all sklearn `
    "$PSScriptRoot\run_service.py"
Write-Host "Frozen backend: $PSScriptRoot\dist\mantra-x-api\mantra-x-api.exe"
