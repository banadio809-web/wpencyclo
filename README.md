# WAPAP – Wordfence-Aligned Plugin Audit Pipeline

Scale-aware static-first pipeline for auditing WordPress plugins, oriented
toward Wordfence Standard Researcher submittability.

**Default posture: start simple (ripgrep). Escalate only when the Wordfence
gate and install count justify the cost.** See
[docs/encyclopedia-index.md](docs/encyclopedia-index.md) for the routing guide.

## Quick start

```bash
# 1. First pass (volume triage)
scripts/discovery/run-all-static.sh /path/to/plugin
scripts/discovery/php/find-hooks.php /path/to/plugin

# 2. Triage every hit through the Wordfence gate
#    → checklists/triage.md

# 3. Escalate survivors
scripts/discovery/semgrep/run-wp-security.sh /path/to/plugin   # needs semgrep
#    PHPCS/WPCS:  phpcs -c rules/phpcs/phpcs.xml /path/to/plugin
#    PHPStan:     phpstan analyse /path/to/plugin -c rules/phpstan/phpstan.neon

# 4. Confirm in the lab
#    → scripts/verification/reproduction-template.md
```

Windows: use `scripts/discovery/powershell/Run-AllSimpleScans.ps1`.

## Layout

| Path | Purpose |
|------|---------|
| `scripts/discovery/rg/` | ripgrep first-pass scanners (dangerous functions, auth/CSRF, XSS/SQLi) |
| `scripts/discovery/powershell/` | Windows equivalents of the rg scanners |
| `scripts/discovery/semgrep/` | Semgrep runner (`rules/semgrep/wp-plugin-security.yaml`) |
| `scripts/discovery/php/find-hooks.php` | Hook/attack-surface mapper (PHP 8+) |
| `scripts/discovery/run-all-static.sh` | Unified static runner |
| `rules/semgrep/` | WP plugin security ruleset |
| `rules/phpcs/`, `rules/phpstan/` | Coding-standards and type-analysis configs |
| `checklists/triage.md` | Wordfence submittability gate + severity triage |
| `docs/` | Routing guide, prerequisites, vuln-class priority, scope rules |
| `scripts/verification/reproduction-template.md` | PoC/report template |

## Requirements

ripgrep + PHP 8 for the simple layer; Semgrep, PHPCS/WPCS, PHPStan for the
heavy layer. Full list: `docs/prerequisites.md`.
