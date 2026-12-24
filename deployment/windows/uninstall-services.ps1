<#
.SYNOPSIS
  Removes the Mantra-X Windows service.
.DESCRIPTION
  Stops and removes MantraXApi only. %ProgramData%\Mantra-X (.env, database,
  logs) is deliberately left intact so no keys or history are ever lost.
#>
[CmdletBinding()]
param([string]$Nssm = "$PSScriptRoot\tools\nssm.exe")
$ErrorActionPreference = "Stop"

if (Get-Service -Name MantraXApi -ErrorAction SilentlyContinue) {
    & $Nssm stop MantraXApi 2>$null | Out-Null
    & $Nssm remove MantraXApi confirm | Out-Null
    Write-Host "MantraXApi removed. Data preserved in $env:ProgramData\Mantra-X"
} else {
    Write-Host "MantraXApi is not installed; nothing to do."
}
