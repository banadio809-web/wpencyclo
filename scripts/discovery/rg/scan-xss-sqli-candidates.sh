#!/usr/bin/env bash
# scan-xss-sqli-candidates.sh
# Heuristic search for XSS and SQL injection sinks/sources.
# Usage: ./scan-xss-sqli-candidates.sh /path/to/plugin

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

echo "=== XSS / SQLi Candidate Scan ==="
echo "Target: $PLUGIN_DIR"
echo

echo "----- Echo / Print of potentially unsanitized data (XSS candidates) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e 'echo\s+\$|print\s+\$|<\?=\s*\$' \
   -e 'echo\s+.*\$_(GET|POST|REQUEST|COOKIE)' \
   -e 'printf?\s*\(.*\$_(GET|POST|REQUEST)' \
   "$PLUGIN_DIR" || true
echo

echo "----- Common escaping functions (good – look for absence near output) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e 'esc_html|esc_attr|esc_url|esc_js|wp_kses|sanitize_text_field|sanitize_email|absint|intval' \
   "$PLUGIN_DIR" || true
echo

echo '----- $wpdb with variable interpolation (SQLi candidates) -----'
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '\$wpdb->(query|get_results|get_var|get_row|get_col)\s*\(\s*["\x27].*\$' \
   -e '\$wpdb->prepare\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- Direct SQL concatenation patterns -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '("SELECT|"INSERT|"UPDATE|"DELETE).*\.' \
   -e '[\x27"]\s*\.\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)' \
   "$PLUGIN_DIR" || true
echo

echo '=== Guidance ==='
echo '- Prefer $wpdb->prepare() for all dynamic SQL.'
echo '- Output in HTML context must be escaped with the correct esc_* function.'
echo '- Context matters: JavaScript, HTML attributes, URLs, CSS all need different escaping.'
