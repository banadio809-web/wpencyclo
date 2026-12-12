# Scan-OptionsStorage.ps1
# Heuristic scan for options/settings storage: unvalidated writes and
# stored-XSS candidates from option reads.
# Windows counterpart of scripts/discovery/rg/scan-options-storage.sh.
#
# Usage: .\Scan-OptionsStorage.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

$PluginDir = (Resolve-Path -LiteralPath $PluginDir).Path

Write-Host "=== Options / Settings Storage Scan ==="
Write-Host "Target: $PluginDir"
Write-Host ""

$Sections = [ordered]@{
    'Option writes with direct superglobal input (unsanitized storage candidates)' =
        @('(update_option|add_option)\s*\(.*\$_(POST|REQUEST|GET)')
    'All option writes (verify each has sanitization + capability + nonce upstream)' =
        @('(update_option|add_option|delete_option)\s*\(')
    'Stored-XSS candidates: echo of get_option / meta values' =
        @('echo\s+.*get_option|<\?=\s*.*get_option', 'echo\s+.*get_(post|user)_meta')
    'Sanitization on write (good - confirm the right function per value type)' =
        @('sanitize_(text_field|textarea_field|email|key|title|url)\s*\(', '(wp_unslash|absint|boolval|wp_kses_post)\s*\(')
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

Write-Host "=== Guidance ==="
Write-Host "- Settings saved without nonce/capability checks = CSRF + privilege issue."
Write-Host "- Data stored unsanitized then echoed later = stored XSS chain; check both ends."
Write-Host "- Prefer the Settings API (register_setting with sanitize_callback)."
