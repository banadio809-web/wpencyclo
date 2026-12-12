#!/usr/bin/env bash
# run-wp-security.sh
# Run the WordPress plugin security Semgrep ruleset against a plugin directory.
# Usage: ./run-wp-security.sh /path/to/plugin [--json] [extra semgrep flags]

set -euo pipefail

PLUGIN_DIR="${1:-.}"
shift || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES="${SCRIPT_DIR}/../../../rules/semgrep/wp-plugin-security.yaml"

if [[ ! -d "$PLUGIN_DIR" ]]; then
  echo "Error: '$PLUGIN_DIR' is not a directory" >&2
  exit 1
fi

if ! command -v semgrep >/dev/null 2>&1; then
  echo "Error: semgrep not found. Install with: pip install semgrep" >&2
  exit 1
fi

echo "Running Semgrep WP Plugin Security rules against: $PLUGIN_DIR"
echo "Rules: $RULES"
echo

set +e
semgrep --config "$RULES" \
        --metrics=off \
        --quiet \
        "$PLUGIN_DIR" \
        "$@"
status=$?
set -e

case "$status" in
  0) echo "No findings." ;;
  1) echo "Semgrep found findings (exit 1). Review hits above; the nonzero exit is intentional for CI." ;;
  *) echo "Semgrep failed with exit $status." >&2 ;;
esac
exit "$status"
