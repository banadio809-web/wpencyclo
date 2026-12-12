#!/usr/bin/env bash
# run-all-static.sh
# Orchestrates the main static discovery tools against a plugin.
# Usage: ./run-all-static.sh /path/to/plugin

set -euo pipefail

PLUGIN_DIR="${1:-.}"
SCRIPT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -d "$PLUGIN_DIR" ]]; then
  echo "Usage: $0 /path/to/plugin" >&2
  exit 1
fi

if ! command -v rg >/dev/null 2>&1; then
  echo "Error: ripgrep (rg) not found. Install from https://github.com/BurntSushi/ripgrep" >&2
  exit 1
fi

echo "=============================================="
echo " WordPress Plugin Static Discovery Suite"
echo " Target: $PLUGIN_DIR"
echo "=============================================="
echo

echo ">>> 1/4  ripgrep – dangerous functions"
bash "$SCRIPT_ROOT/rg/scan-dangerous-functions.sh" "$PLUGIN_DIR" || true
echo

echo ">>> 2/4  ripgrep – auth / CSRF"
bash "$SCRIPT_ROOT/rg/scan-auth-and-csrf.sh" "$PLUGIN_DIR" || true
echo

echo ">>> 3/4  ripgrep – XSS / SQLi candidates"
bash "$SCRIPT_ROOT/rg/scan-xss-sqli-candidates.sh" "$PLUGIN_DIR" || true
echo

echo ">>> 4/4  Semgrep – WP security rules"
if command -v semgrep >/dev/null 2>&1; then
  bash "$SCRIPT_ROOT/semgrep/run-wp-security.sh" "$PLUGIN_DIR" || true
else
  echo "Semgrep not installed – skipping"
fi
echo

echo "=============================================="
echo " Static scan finished."
echo " Next: open checklists/triage.md and start triaging hits."
echo "=============================================="
