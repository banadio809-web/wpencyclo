#!/usr/bin/env bash
# scan-dangerous-functions.sh
# Fast ripgrep scan for high-risk PHP functions and patterns common in WP plugins.
# Usage: ./scan-dangerous-functions.sh /path/to/plugin [extra rg flags]

set -euo pipefail

PLUGIN_DIR="${1:-.}"
shift || true

if [[ ! -d "$PLUGIN_DIR" ]]; then
  echo "Error: '$PLUGIN_DIR' is not a directory" >&2
  exit 1
fi

if ! command -v rg >/dev/null 2>&1; then
  echo "Error: ripgrep (rg) not found. Install from https://github.com/BurntSushi/ripgrep" >&2
  exit 1
fi

echo "=== Dangerous / High-Risk Function Scan ==="
echo "Target: $PLUGIN_DIR"
echo

# Categories of interest.
# Keys must be single-quoted: they contain $-signs and would expand under set -u otherwise.
declare -A PATTERNS=(
  ['Code Execution']='(eval|assert|create_function)\s*\(|preg_replace\s*\(.*/e|call_user_func(_array)?\s*\('
  ['Unserialize / Object Injection']='(unserialize|maybe_unserialize)\s*\('
  ['File Inclusion']='(include|require|include_once|require_once)\s*\(?\s*\$'
  ['File System (write/delete)']='(file_put_contents|fwrite|fputs|unlink|rmdir|mkdir|move_uploaded_file|copy|rename)\s*\('
  ['Shell / Process']='(exec|shell_exec|system|passthru|proc_open|popen)\s*\(|`[^`]*`'
  ['SQL (raw)']='(\$wpdb->(query|get_results|get_var|get_row|get_col)|mysqli?_query|mysql_query)\s*\('
  ['Dynamic Callbacks']='(call_user_func|call_user_func_array|array_map|array_filter|usort|uasort|uksort)\s*\(.*\$'
  ['Extract / Variable Variables']='(extract\s*\(|\$\$[a-zA-Z_])'
  ['Open Redirect candidates']='(wp_redirect|wp_safe_redirect|header\s*\(\s*["\x27]Location)'
  ['Direct $_REQUEST / $_GET / $_POST usage']='\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\['
)

# Fixed order so output is deterministic across runs (associative arrays iterate randomly).
ORDER=(
  "Code Execution"
  "Unserialize / Object Injection"
  "File Inclusion"
  "File System (write/delete)"
  "Shell / Process"
  "SQL (raw)"
  "Dynamic Callbacks"
  "Extract / Variable Variables"
  "Open Redirect candidates"
  'Direct $_REQUEST / $_GET / $_POST usage'
)

for category in "${ORDER[@]}"; do
  echo "----- $category -----"
  rg -n -H --no-heading \
     --type php \
     -g '!vendor/**' -g '!node_modules/**' -g '!*.min.js' \
     -e "${PATTERNS[$category]}" \
     "$PLUGIN_DIR" "$@" || true
  echo
done

echo "=== Scan complete ==="
echo "Tip: Pipe interesting hits into triage notes. Follow up with capability / nonce / sanitization checks."
