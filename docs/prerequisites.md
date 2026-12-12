# Prerequisites & Tool Install

The pipeline is layered: the simple layer (ripgrep/PowerShell/PHP) must work
before the heavy layer (Semgrep/Psalm/PHPCS) is needed.

## Simple layer (required)

| Tool | Check | Install |
|------|-------|---------|
| ripgrep | `rg --version` | `winget install BurntSushi.ripgrep` / `apt install ripgrep` / `brew install ripgrep` |
| PHP ≥ 8.0 | `php --version` | php.net, or `apt install php-cli` (needed for `find-hooks.php`) |
| PowerShell 7 (Windows path only) | `pwsh --version` | `winget install Microsoft.PowerShell` |

## Heavy layer (escalation only)

| Tool | Check | Install |
|------|-------|---------|
| Semgrep | `semgrep --version` | `pip install semgrep` |
| PHPCS + WPCS | `phpcs -i` lists `WordPress` standards | `composer global require wp-coding-standards/wpcs dealerdirect/phpcodesniffer-composer-installer` |
| PHPStan + WP stubs | `phpstan --version` | `composer require --dev phpstan/phpstan szepeviktor/phpstan-wordpress` |
| Psalm (optional alternative) | `psalm --version` | `composer require --dev vimeo/psalm`; load WordPress stubs |
| Composer audit | `composer audit` (Composer ≥ 2.4) | ships with Composer |

## Dynamic lab (confirmation stage)

- **Local WordPress**: Docker (`docker run -d -p 8080:80 wordpress:php8.2-apache` plus a MySQL container) or LocalWP.
- **WP-CLI**: reset DB, create subscriber/admin test users, toggle plugin state.
- **Intercepting proxy**: Burp Suite or OWASP ZAP for request tampering.
- **WPScan CLI** (researcher mode): known-CVE checks against the plugin version.

## Usage quick reference

```bash
# Volume / first pass
scripts/discovery/run-all-static.sh /path/to/plugin
scripts/discovery/php/find-hooks.php /path/to/plugin

# Escalation
scripts/discovery/semgrep/run-wp-security.sh /path/to/plugin

# Triage
#  → checklists/triage.md (Wordfence gate)
```

PowerShell equivalents live in `scripts/discovery/powershell/`.
