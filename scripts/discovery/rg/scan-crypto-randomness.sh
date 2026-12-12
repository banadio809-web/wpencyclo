#!/usr/bin/env bash
# scan-crypto-randomness.sh
# Heuristic scan for weak crypto, weak randomness, and hardcoded secrets.
# Usage: ./scan-crypto-randomness.sh /path/to/plugin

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

echo "=== Crypto / Randomness / Secrets Scan ==="
echo "Target: $PLUGIN_DIR"
echo

echo "----- Weak hash functions (verify context: password/token storage is bad, cache keys may be ok) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '\b(md5|sha1|crc32)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- Weak randomness (rand/mt_rand are predictable; use random_int or wp_rand) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '\b(rand|mt_rand|srand|mt_srand|uniqid|lcg_value)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- CSPRNG usage (good) -----"
rg -n -H --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '(random_int|random_bytes|wp_rand|wp_generate_password|wp_generate_uuid4|openssl_random_pseudo_bytes|hash_equals|hash_hmac)\s*\(' \
   "$PLUGIN_DIR" || true
echo

echo "----- Hardcoded credential candidates (heuristic – verify each) -----"
rg -n -H -i --type php -g '!vendor/**' -g '!node_modules/**' \
   -e '\b(api_key|apikey|api_secret|secret|password|passwd|token|access_token)\b\s*=\s*["\x27][^"\x27]{8,}["\x27]' \
   "$PLUGIN_DIR" || true
echo

echo "=== Guidance ==="
echo '- md5/sha1 for passwords: use wp_hash_password / password_hash().'
echo '- Tokens and nonces need random_int()/wp_rand(), never rand()/mt_rand().'
echo '- Compare hashes with hash_equals() to avoid timing attacks.'
echo '- Hardcoded credentials must move to env/config; rotate anything committed.'
