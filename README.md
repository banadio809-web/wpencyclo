# WAPAP – Wordfence-Aligned Plugin Audit Pipeline

Scale-aware static-first pipeline for auditing WordPress plugins, oriented
toward Wordfence Standard Researcher submittability.

**Default posture: start simple (ripgrep). Escalate only when the Wordfence
gate and install count justify the cost.** See
[docs/encyclopedia-index.md](docs/encyclopedia-index.md) for the routing guide.

## Quick start

```bash
# 1. First pass (volume triage)
scripts/discovery/run-all-static.sh /path/to/plugin        # 6 rg scans in parallel + semgrep
scripts/discovery/php/find-hooks.php /path/to/plugin

# 2. Triage every hit through the Wordfence gate
#    → checklists/triage.md (G1-G7) + docs/wordfence-standard-researcher-scope.md

# 3. Escalate survivors
scripts/discovery/semgrep/run-wp-security.sh /path/to/plugin   # needs semgrep
#    PHPCS/WPCS:  phpcs -c rules/phpcs/phpcs.xml /path/to/plugin
#    PHPStan:     phpstan analyse /path/to/plugin -c rules/phpstan/phpstan.neon

# 4. Confirm in the lab
#    → scripts/verification/reproduction-template.md
```

Windows: use `scripts/discovery/powershell/Run-AllSimpleScans.ps1`.

## MCP server (self-hostable)

The toolkit also runs as an **MCP server** for Claude Desktop / Claude Code /
Cursor and any MCP client — zero dependencies, Node ≥ 18, stdio only:

```bash
cd mcp && npm test && node server.js
```

Tools: `wapap_scan` (6 scans + Wordfence lead list), `wapap_find_hooks`
(attack surface), `wapap_plugin_metadata` (wordpress.org installs + latest
version → gate G1/G6), `wapap_semgrep`, `wapap_check_environment`,
`wapap_load_doc`. Config snippets and the full workflow:
[mcp/README.md](mcp/README.md).

## Layout

| Path | Purpose |
|------|---------|
| `scripts/discovery/rg/` | ripgrep first-pass scanners (dangerous functions, auth/CSRF, XSS/SQLi, crypto/secrets, uploads, options) |
| `scripts/discovery/powershell/` | Windows equivalents of the rg scanners |
| `scripts/discovery/semgrep/` | Semgrep runner (`rules/semgrep/wp-plugin-security.yaml`) |
| `scripts/discovery/php/find-hooks.php` | Hook/attack-surface mapper (PHP 8+) |
| `scripts/discovery/run-all-static.sh` | Unified static runner (parallel rg scans + semgrep) |
| `mcp/` | Self-hostable MCP server (Node ≥ 18, zero deps) |
| `rules/semgrep/` | WP plugin security ruleset |
| `rules/phpcs/`, `rules/phpstan/` | Coding-standards and type-analysis configs |
| `checklists/triage.md` | Wordfence submittability gate + severity triage |
| `docs/` | Routing guide, prerequisites, vuln-class priority, scope rules |
| `scripts/verification/reproduction-template.md` | PoC/report template |

## Requirements

ripgrep + PHP 8 for the simple layer; Semgrep, PHPCS/WPCS, PHPStan for the
heavy layer. Full list: `docs/prerequisites.md`.
