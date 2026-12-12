# Scan-DangerousFunctions.ps1
# Fast pattern scan for high-risk PHP functions and patterns common in WP plugins.
# Windows counterpart of scripts/discovery/rg/scan-dangerous-functions.sh.
#
# Usage: .\Scan-DangerousFunctions.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

$PluginDir = (Resolve-Path -LiteralPath $PluginDir).Path

Write-Host "=== Dangerous / High-Risk Function Scan ==="
Write-Host "Target: $PluginDir"
Write-Host ""

$Categories = [ordered]@{
    'Code Execution'                       = '(eval|assert|create_function)\s*\(|preg_replace\s*\(.*/e|call_user_func(_array)?\s*\('
    'Unserialize / Object Injection'       = '(unserialize|maybe_unserialize)\s*\('
    'File Inclusion'                       = '(include|require|include_once|require_once)\s*\(?\s*\$'
    'File System (write/delete)'           = '(file_put_contents|fwrite|fputs|unlink|rmdir|mkdir|move_uploaded_file|copy|rename)\s*\('
    'Shell / Process'                      = '(exec|shell_exec|system|passthru|proc_open|popen)\s*\('
    'SQL (raw)'                            = '(\$wpdb->(query|get_results|get_var|get_row|get_col)|mysqli?_query|mysql_query)\s*\('
    'Dynamic Callbacks'                    = '(call_user_func|call_user_func_array|array_map|array_filter|usort|uasort|uksort)\s*\(.*\$'
    'Extract / Variable Variables'         = '(extract\s*\(|\$\$[a-zA-Z_])'
    'Open Redirect candidates'             = '(wp_redirect|wp_safe_redirect|header\s*\(\s*["'']Location)'
    'Direct $_REQUEST / $_GET / $_POST'    = '\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\['
}

foreach ($category in $Categories.Keys) {
    Write-Host "----- $category -----"
    Get-ChildItem -LiteralPath $PluginDir -Recurse -Filter *.php |
        Where-Object { $_.FullName -notmatch '\\(vendor|node_modules)\\' } |
        Select-String -Pattern $Categories[$category] |
        ForEach-Object { "{0}:{1}: {2}" -f $_.Path, $_.LineNumber, $_.Line.Trim() }
    Write-Host ""
}

Write-Host "=== Scan complete ==="
Write-Host "Tip: Pipe interesting hits into triage notes. Follow up with capability / nonce / sanitization checks."
