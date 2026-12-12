# Scan-AuthAndCsrf.ps1
# Looks for missing capability checks, missing nonces, and privileged actions.
# Windows counterpart of scripts/discovery/rg/scan-auth-and-csrf.sh.
#
# Usage: .\Scan-AuthAndCsrf.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

$PluginDir = (Resolve-Path -LiteralPath $PluginDir).Path

Write-Host "=== Auth / Capability / Nonce Scan ==="
Write-Host "Target: $PluginDir"
Write-Host ""

$Sections = [ordered]@{
    'Privileged hooks & AJAX actions (look for missing current_user_can / check_ajax_referer)' =
        @('add_action\s*\(\s*["''](wp_ajax_|admin_post_|admin_init|wp_ajax_nopriv_)', 'register_rest_route')
    'current_user_can / user_can usage (good)' =
        @('current_user_can\s*\(|user_can\s*\(')
    'Nonce checks (good)' =
        @('wp_verify_nonce|check_admin_referer|check_ajax_referer|wp_create_nonce')
    'Direct privilege-sensitive operations without obvious guards nearby (heuristic - human review required)' =
        @('(update_option|delete_option|add_option|wp_insert_user|wp_update_user|wp_delete_user|wp_insert_post|wp_delete_post|update_user_meta|delete_user_meta)\s*\(')
}

$files = Get-ChildItem -LiteralPath $PluginDir -Recurse -Filter *.php |
    Where-Object { $_.FullName -notmatch '\\(vendor|node_modules)\\' }

foreach ($section in $Sections.Keys) {
    Write-Host "----- $section -----"
    foreach ($pattern in $Sections[$section]) {
        $files | Select-String -Pattern $pattern |
            ForEach-Object { "{0}:{1}: {2}" -f $_.Path, $_.LineNumber, $_.Line.Trim() }
    }
    Write-Host ""
}

Write-Host "=== Notes ==="
Write-Host "- AJAX handlers registered with wp_ajax_nopriv_ are reachable by unauthenticated users."
Write-Host "- REST routes need permission_callback."
Write-Host "- Always verify the capability string is actually checked before sensitive actions."
Write-Host "- Missing nonce on state-changing actions = CSRF."
