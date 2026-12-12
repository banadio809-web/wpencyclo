# Scan-FileUpload.ps1
# Heuristic scan for file-upload handling and its validation gaps.
# Windows counterpart of scripts/discovery/rg/scan-file-upload.sh.
#
# Usage: .\Scan-FileUpload.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

$PluginDir = (Resolve-Path -LiteralPath $PluginDir).Path

Write-Host "=== File Upload Scan ==="
Write-Host "Target: $PluginDir"
Write-Host ""

$Sections = [ordered]@{
    '$_FILES usage (trace who can reach it and what is validated)' =
        @('\$_FILES\s*\[')
    'Upload handling calls (audit overrides and destination)' =
        @('(move_uploaded_file|wp_handle_upload|wp_handle_sideload|wp_upload_bits|media_handle_upload)\s*\(')
    'Custom overrides / mimes arrays (weak allowlists or blacklist logic)' =
        @('(overrides|upload_overrides|mimes)\s*=')
    'Validation functions (good - confirm they run BEFORE the write)' =
        @('(wp_check_filetype|wp_check_filetype_and_ext|get_allowed_mime_types|finfo_file|mime_content_type|is_uploaded_file|current_user_can\s*\(\s*["'']upload_files)')
    'Uploaded file writes with user-influenced names (path traversal candidates)' =
        @('(file_put_contents|fopen|copy|rename)\s*\([^)]*\$_(FILES|GET|POST|REQUEST)')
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
Write-Host "- Prefer wp_handle_upload() with default overrides; never trust `$_FILES[name]."
Write-Host "- Validate type with wp_check_filetype_and_ext(), not just extension."
Write-Host "- Enforce current_user_can(upload_files) or a specific capability before handling."
Write-Host "- Generate the stored filename yourself (sanitize + random suffix)."
