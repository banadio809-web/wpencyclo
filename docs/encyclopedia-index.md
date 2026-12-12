# Encyclopedia Index & Tool Selection Guide
**Wordfence-Aligned Plugin Audit Pipeline (WAPAP) – Scale-Aware Routing**

> **Core reminder**: Simpler tools (ripgrep, PowerShell, pure PHP scripts) frequently outperform heavy SAST (Semgrep, Psalm, PHPStan) for volume triage, first-pass discovery, and Windows environments. Always start light. Escalate only when the signal justifies the cost.

---

## 1. Decision Matrix – Which Page to Open

| Situation | Scale | Recommended First Tools | Encyclopedia Page / Scripts | Escalate To |
|-----------|-------|--------------------------|-----------------------------|-------------|
| **Quick surface scan** of 1 plugin | 1 | ripgrep scripts | `scripts/discovery/rg/` | Semgrep only if interesting hits |
| **Batch triage** of many plugins (10–100+) | High volume | ripgrep + PowerShell wrappers | `scripts/discovery/rg/` + `scripts/discovery/powershell/` | Selective Semgrep on top hits only |
| **Deep single-plugin audit** (high install count or High Threat candidate) | 1, high value | Full static pipeline | `scripts/discovery/run-all-static.sh` then lab | Psalm/PHPStan + Burp |
| **Windows-only or mixed environment** | Any | PowerShell first | `scripts/discovery/powershell/` | Cross-platform bash equivalents |
| **Missing capability / nonce / AJAX surface** | Any | rg auth scan + find-hooks.php | `rg/scan-auth-and-csrf.sh` + `php/find-hooks.php` | Semgrep missing-cap rules |
| **XSS / SQLi candidate hunting** | Any | rg XSS/SQLi scanner | `rg/scan-xss-sqli-candidates.sh` | Semgrep + Psalm taint |
| **Dangerous functions / RCE patterns** | Any | rg dangerous-functions | `rg/scan-dangerous-functions.sh` | Semgrep + manual review |
| **Dependency / known CVE check** | Any | `composer audit` | Prerequisites + SCA notes | WPScan DB / Wordfence Intelligence |
| **Confirmation & PoC** | After gate pass | Local lab + reproduction template | `labs/` + `verification/reproduction-template.md` | Burp/ZAP + SQLMap |
| **Triage decision** | After any static hit | Wordfence Submittability Gate | `checklists/triage.md` | — |
| **Agent/LLM-driven audit** (Claude Desktop, Claude Code, Cursor) | Any | MCP server | `mcp/server.js` (see `mcp/README.md`) | Same gate applies |

---

## 2. Why Simpler Tools Often Win

- **Speed**: ripgrep finishes in seconds on large plugins; Semgrep/Psalm can take minutes and produce noise.
- **Volume**: When triaging dozens of plugins, the cost of spinning heavy analyzers on every one destroys throughput. Run light scanners first, then deep tools only on the 5–10% that look promising.
- **Signal clarity**: Pattern-based hits (rg) are easy for a human to verify quickly. Heavy tools generate many low-confidence findings that still need the same human gate.
- **Environment**: PowerShell scripts work natively on Windows researcher machines without WSL friction.
- **Maintainability**: Simple scripts break less often and are easier to extend for new Wordfence-relevant patterns.

**Rule of thumb**:
- 1–3 plugins → you can afford the full stack.
- 10+ plugins → start with rg + PowerShell, apply heavy tools only to survivors of the Wordfence gate.

---

## 3. Recommended Default Paths

### Path A – High Volume / First Pass (most common)
1. `rg` dangerous-functions + auth/CSRF + XSS/SQLi scanners (or PowerShell equivalents)
2. Quick human glance + Wordfence gate (`checklists/triage.md`)
3. Only if it passes → escalate to Semgrep / Psalm / lab

### Path B – High-Value Single Plugin
1. Full `run-all-static.sh` (rg + Semgrep)
2. Psalm or PHPStan with WP stubs
3. PHPCS + WPCS
4. Wordfence gate
5. Dynamic lab confirmation

### Path C – Windows-Centric
1. PowerShell scanners first
2. Same triage gate
3. Cross-platform tools only if needed

---

## 4. Encyclopedia Map (Current Pages)

| Task | Primary Location |
|------|------------------|
| Fast pattern discovery (bash) | `scripts/discovery/rg/` |
| → Dangerous functions | `scan-dangerous-functions.sh` |
| → Auth / capability / CSRF | `scan-auth-and-csrf.sh` |
| → XSS / SQLi candidates | `scan-xss-sqli-candidates.sh` |
| → Crypto / randomness / secrets | `scan-crypto-randomness.sh` |
| → File upload | `scan-file-upload.sh` |
| → Options / settings storage | `scan-options-storage.sh` |
| → Run all six (parallel) | `run-all-static.sh` |
| Fast pattern discovery (PowerShell) | `scripts/discovery/powershell/` |
| → Dangerous functions | `Scan-DangerousFunctions.ps1` |
| → Auth / capability / CSRF | `Scan-AuthAndCsrf.ps1` |
| → XSS / SQLi candidates | `Scan-XssSqliCandidates.ps1` |
| → Crypto / randomness / secrets | `Scan-CryptoRandomness.ps1` |
| → File upload | `Scan-FileUpload.ps1` |
| → Options / settings storage | `Scan-OptionsStorage.ps1` |
| → Run all six simple scans | `Run-AllSimpleScans.ps1` |
| MCP server (agent-driven auditing) | `mcp/server.js` (zero-dep, Node ≥ 18) |
| → All scans + Wordfence lead list | tool `wapap_scan` |
| → Attack surface map | tool `wapap_find_hooks` |
| → wordpress.org installs + latest version | tool `wapap_plugin_metadata` |
| → Semgrep escalation | tool `wapap_semgrep` |
| Semantic / custom rules | `scripts/discovery/semgrep/` + `rules/semgrep/` |
| Type / taint analysis | `rules/phpstan/` (Psalm folder reserved) |
| Coding standards + security sniffs | `rules/phpcs/` |
| Hook / attack surface mapping | `scripts/discovery/php/find-hooks.php` |
| Unified static runner (bash) | `scripts/discovery/run-all-static.sh` |
| Triage & Wordfence gate | `checklists/triage.md` |
| Scope rules | `docs/wordfence-standard-researcher-scope.md` |
| Vulnerability class priority | `docs/vulnerability-classes.md` |
| PoC / reproduction | `scripts/verification/reproduction-template.md` |
| Prerequisites & tool install | `docs/prerequisites.md` |
| This routing guide | `docs/encyclopedia-index.md` |

---

## 5. Maintenance Rule

When adding any new script or rule:
- Decide which **scale** it belongs to (volume vs deep).
- Put it in the correct folder.
- Update this index so the “correct page” is always discoverable.
- Prefer extending the simple rg / PowerShell layer before adding heavy-tool complexity.

**Default posture**: Start simple. Escalate only when the Wordfence gate and install count justify the extra cost.
