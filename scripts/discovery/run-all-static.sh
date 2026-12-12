#!/usr/bin/env bash
# run-all-static.sh
# Orchestrates the main static discovery tools against a plugin.
# The six ripgrep scans run in parallel; output is printed in fixed order.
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

OUTDIR="$(mktemp -d)"
trap 'rm -rf "$OUTDIR"' EXIT

run_scan() {
  local name="$1" script="$2"
  bash "$SCRIPT_ROOT/rg/$script" "$PLUGIN_DIR" > "$OUTDIR/$name.txt" 2>&1 || true
}

echo ">>> Launching 6 ripgrep scans in parallel..."
run_scan dangerous scan-dangerous-functions.sh &
run_scan auth      scan-auth-and-csrf.sh &
run_scan xss       scan-xss-sqli-candidates.sh &
run_scan crypto    scan-crypto-randomness.sh &
run_scan upload    scan-file-upload.sh &
run_scan options   scan-options-storage.sh &
wait
echo ">>> All ripgrep scans finished."
echo

for name in dangerous auth xss crypto upload options; do
  cat "$OUTDIR/$name.txt"
  echo
done

echo ">>> Semgrep – WP security rules"
if command -v semgrep >/dev/null 2>&1; then
  bash "$SCRIPT_ROOT/semgrep/run-wp-security.sh" "$PLUGIN_DIR" || true
else
  echo "Semgrep not installed – skipping (pip install semgrep)"
fi
echo

echo "=============================================="
echo " Static scan finished."
echo " Next: open checklists/triage.md and start triaging hits."
echo "=============================================="
