#!/usr/bin/env bash
# scan-options-storage.sh
# Heuristic scan for options/settings storage: unvalidated writes and
# stored-XSS candidates from option reads.
# Usage: ./scan-options-storage.sh /path/to/plugin

set -euo pipefail

PLUGIN_DIR="${1:-.}"

if [[ ! -d "$PLUGIN_DIR" ]]; then
  echo "Error: '$PLUGIN_DIR' is not a directory" >&2
  exit 1
fi

if ! command -v rg >/dev/null 2>&1; then
  echo "Error: ripgrep (rg) not found. Install from https://github.com/BurntSushi/ripgrep" >&2
  exit 1
fi

echo "=== Options / Settings Storage Scan ==="
echo "Target: $PLUGIN_DIR"
echo

echo "----- Option writes with direct superglobal input (unsanitized storage candidates) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(update_option|add_option)\s*\(.*\$_(POST|REQUEST|GET)' \
   "$PLUGIN_DIR" || true
echo

echo "----- All option writes (verify each has sanitization + capability + nonce upstream) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(update_option|add_option|delete_option)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- Stored-XSS candidates: echo of get_option / get_post_meta values -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e 'echo\s+.*get_option|<\?=\s*.*get_option' \
   -e 'echo\s+.*get_(post|user)_meta' \
   "$PLUGIN_DIR" || true
echo

echo "----- Sanitization on write (good – confirm the right function per value type) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e 'sanitize_(text_field|textarea_field|email|key|title|url)\s*\(' \
   -e '(wp_unslash|absint|boolval|wp_kses_post)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "=== Guidance ==="
echo '- Settings saved without nonce/capability checks = CSRF + privilege issue.'
echo '- Data stored unsanitized then echoed later = stored XSS chain; check both ends.'
echo '- Prefer the Settings API (register_setting with sanitize_callback).'
