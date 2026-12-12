# Scan-XssSqliCandidates.ps1
# Heuristic search for XSS and SQL injection sinks/sources.
# Windows counterpart of scripts/discovery/rg/scan-xss-sqli-candidates.sh.
#
# Usage: .\Scan-XssSqliCandidates.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

$PluginDir = (Resolve-Path -LiteralPath $PluginDir).Path

Write-Host "=== XSS / SQLi Candidate Scan ==="
Write-Host "Target: $PluginDir"
Write-Host ""

$Sections = [ordered]@{
    'Echo / Print of potentially unsanitized data (XSS candidates)' =
        @('echo\s+\$|print\s+\$|<\?=\s*\$', 'echo\s+.*\$_(GET|POST|REQUEST|COOKIE)', 'printf?\s*\(.*\$_(GET|POST|REQUEST)')
    'Common escaping functions (good - look for absence near output)' =
        @('esc_html|esc_attr|esc_url|esc_js|wp_kses|sanitize_text_field|sanitize_email|absint|intval')
    'wpdb with variable interpolation (SQLi candidates)' =
        @('\$wpdb->(query|get_results|get_var|get_row|get_col)\s*\(\s*["''].*\$', '\$wpdb->prepare\s*\(')
    'Direct SQL concatenation patterns' =
        @('("SELECT|"INSERT|"UPDATE|"DELETE).*\.', '["'']\s*\.\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)')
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
Write-Host "- Prefer `$wpdb->prepare() for all dynamic SQL."
Write-Host "- Output in HTML context must be escaped with the correct esc_* function."
Write-Host "- Context matters: JavaScript, HTML attributes, URLs, CSS all need different escaping."
