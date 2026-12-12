# Scan-CryptoRandomness.ps1
# Heuristic scan for weak crypto, weak randomness, and hardcoded secrets.
# Windows counterpart of scripts/discovery/rg/scan-crypto-randomness.sh.
#
# Usage: .\Scan-CryptoRandomness.ps1 -PluginDir C:\path\to\plugin

param(
    [Parameter(Mandatory = $true)]
    [string]$PluginDir
)

if (-not (Test-Path -LiteralPath $PluginDir -PathType Container)) {
    Write-Error "'$PluginDir' is not a directory"
    exit 1
}

$PluginDir = (Resolve-Path -LiteralPath $PluginDir).Path

Write-Host "=== Crypto / Randomness / Secrets Scan ==="
Write-Host "Target: $PluginDir"
Write-Host ""

$Sections = [ordered]@{
    'Weak hash functions (verify context)' =
        @('\b(md5|sha1|crc32)\s*\(')
    'Weak randomness (use random_int or wp_rand)' =
        @('\b(rand|mt_rand|srand|mt_srand|uniqid|lcg_value)\s*\(')
    'CSPRNG usage (good)' =
        @('(random_int|random_bytes|wp_rand|wp_generate_password|wp_generate_uuid4|openssl_random_pseudo_bytes|hash_equals|hash_hmac)\s*\(')
    'Hardcoded credential candidates (heuristic - verify each)' =
        @('\b(api_key|apikey|api_secret|secret|password|passwd|token|access_token)\b\s*=\s*["''][^"'']{8,}["'']')
}

$files = Get-ChildItem -LiteralPath $PluginDir -Recurse -Filter *.php |
    Where-Object { $_.FullName -notmatch '\\(vendor|node_modules)\\' }

foreach ($section in $Sections.Keys) {
    Write-Host "----- $section -----"
    foreach ($pattern in $Sections[$section]) {
        $options = [System.Text.RegularExpressions.RegexOptions]::None
        if ($section -like 'Hardcoded*') { $options = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
        $files | Select-String -Pattern $pattern -CaseSensitive:$($options -eq [System.Text.RegularExpressions.RegexOptions]::None) |
            ForEach-Object { "{0}:{1}: {2}" -f $_.Path, $_.LineNumber, $_.Line.Trim() }
    }
    Write-Host ""
}

Write-Host "=== Guidance ==="
Write-Host "- md5/sha1 for passwords: use wp_hash_password / password_hash()."
Write-Host "- Tokens and nonces need random_int()/wp_rand(), never rand()/mt_rand()."
Write-Host "- Compare hashes with hash_equals() to avoid timing attacks."
Write-Host "- Hardcoded credentials must move to env/config; rotate anything committed."
