#!/usr/bin/env bash
# scan-auth-and-csrf.sh
# Looks for missing capability checks, missing nonces, and privileged actions.
# Usage: ./scan-auth-and-csrf.sh /path/to/plugin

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

echo "=== Auth / Capability / Nonce Scan ==="
echo "Target: $PLUGIN_DIR"
echo

echo "----- Privileged hooks & AJAX actions (look for missing current_user_can / check_ajax_referer) -----"
rg -n -H --type php \
   -g '!vendor/**' -g '!node_modules/**' \
   -e 'add_action\s*\(\s*["\x27](wp_ajax_|admin_post_|admin_init|wp_ajax_nopriv_)' \
   -e 'register_rest_route' \
   "$PLUGIN_DIR" || true
echo

echo "----- current_user_can / user_can usage (good) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e 'current_user_can\s*\(|user_can\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- Nonce checks (good) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e 'wp_verify_nonce|check_admin_referer|check_ajax_referer|wp_create_nonce' \
   "$PLUGIN_DIR" || true
echo

echo "----- Direct privilege-sensitive operations without obvious guards nearby -----"
# This is heuristic – human review required
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(update_option|delete_option|add_option|wp_insert_user|wp_update_user|wp_delete_user|wp_insert_post|wp_delete_post|update_user_meta|delete_user_meta)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "=== Notes ==="
echo "- AJAX handlers registered with wp_ajax_nopriv_ are reachable by unauthenticated users."
echo "- REST routes need permission_callback."
echo "- Always verify the capability string is actually checked before sensitive actions."
echo "- Missing nonce on state-changing actions = CSRF."
