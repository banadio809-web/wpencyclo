#!/usr/bin/env bash
# scan-file-upload.sh
# Heuristic scan for file-upload handling and its validation gaps.
# Usage: ./scan-file-upload.sh /path/to/plugin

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

echo "=== File Upload Scan ==="
echo "Target: $PLUGIN_DIR"
echo

echo '----- $_FILES usage (trace who can reach it and what is validated) -----'
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '\$_FILES\s*\[' \
   "$PLUGIN_DIR" || true
echo

echo "----- Upload handling calls (audit overrides and destination) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(move_uploaded_file|wp_handle_upload|wp_handle_sideload|wp_upload_bits|media_handle_upload)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- Custom overrides / mimes arrays (weak allowlists or blacklist logic) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(overrides|upload_overrides|mimes)\s*=' \
   "$PLUGIN_DIR" || true
echo

echo "----- Validation functions (good – confirm they run BEFORE the write) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(wp_check_filetype|wp_check_filetype_and_ext|get_allowed_mime_types|finfo_file|mime_content_type|is_uploaded_file|current_user_can\s*\(\s*["\x27]upload_files)' \
   "$PLUGIN_DIR" || true
echo

echo "----- Uploaded file writes with user-influenced names (path traversal candidates) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(file_put_contents|fopen|copy|rename)\s*\([^)]*\$_(FILES|GET|POST|REQUEST)' \
   "$PLUGIN_DIR" || true
echo

echo "=== Guidance ==="
echo '- Prefer wp_handle_upload() with default overrides; never trust $_FILES[name].'
echo '- Validate type with wp_check_filetype_and_ext(), not just extension.'
echo '- Enforce current_user_can(upload_files) or a specific capability before handling.'
echo '- Generate the stored filename yourself (sanitize + random suffix).'
