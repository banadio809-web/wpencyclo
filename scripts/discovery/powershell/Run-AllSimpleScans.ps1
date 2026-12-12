# Run-AllSimpleScans.ps1
# Runs all three simple scanners against a plugin directory.
# Windows counterpart of scripts/discovery/run-all-static.sh (rg layer only).
#
# Usage: .\Run-AllSimpleScans.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

$ScriptRoot = $PSScriptRoot

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

Write-Host "=============================================="
Write-Host " WordPress Plugin Simple Scan Suite"
Write-Host " Target: $PluginDir"
Write-Host "=============================================="
Write-Host ""

Write-Host ">>> 1/6  Dangerous functions"
& "$ScriptRoot\Scan-DangerousFunctions.ps1" -PluginDir $PluginDir
Write-Host ""

Write-Host ">>> 2/6  Auth / CSRF"
& "$ScriptRoot\Scan-AuthAndCsrf.ps1" -PluginDir $PluginDir
Write-Host ""

Write-Host ">>> 3/6  XSS / SQLi candidates"
& "$ScriptRoot\Scan-XssSqliCandidates.ps1" -PluginDir $PluginDir
Write-Host ""

Write-Host ">>> 4/6  Crypto / randomness / secrets"
& "$ScriptRoot\Scan-CryptoRandomness.ps1" -PluginDir $PluginDir
Write-Host ""

Write-Host ">>> 5/6  File upload"
& "$ScriptRoot\Scan-FileUpload.ps1" -PluginDir $PluginDir
Write-Host ""

Write-Host ">>> 6/6  Options / settings storage"
& "$ScriptRoot\Scan-OptionsStorage.ps1" -PluginDir $PluginDir
Write-Host ""

Write-Host "=============================================="
Write-Host " Simple scan finished."
Write-Host " Next: open checklists/triage.md and start triaging hits."
Write-Host "=============================================="
