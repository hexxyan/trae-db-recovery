#!/bin/zsh
set -euo pipefail

# One-shot macOS SQLCipher key scanner for a running Trae AI process.
# Run this from a real Terminal with sudo after:
#   1) csrutil status shows Debugging Restrictions: disabled
#   2) sudo lldb can attach to a temporary sleep process

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCANNER="$ROOT/bin/scan_trae_sqlcipher_key"
DATABASE="${1:-}"
OUTPUT="${2:-$ROOT/work/trae-sqlcipher-key.json}"

if [[ -z "$DATABASE" ]]; then
  print -u2 "usage: $0 /path/to/database.db [output-key.json]"
  exit 2
fi

if [[ ! -x "$SCANNER" ]]; then
  print -u2 "scanner not found or not executable: $SCANNER"
  print -u2 "build it first:"
  print -u2 "  mkdir -p bin"
  print -u2 "  clang -Wall -Wextra -O2 src/scan_trae_sqlcipher_key.c -o bin/scan_trae_sqlcipher_key"
  exit 1
fi

AI_PID="$(pgrep -f 'vscode-crash-reporter-process-type=ai' | tail -n 1 || true)"
if [[ -z "$AI_PID" ]]; then
  print -u2 "Trae AI process is not running (no vscode-crash-reporter-process-type=ai)."
  exit 1
fi

if [[ -e "$OUTPUT" ]]; then
  print -u2 "Refusing to overwrite existing key file: $OUTPUT"
  exit 1
fi

mkdir -p "$(dirname "$OUTPUT")"
print "scanning pid=$AI_PID"
print "database=$DATABASE"
print "output=$OUTPUT"
exec sudo "$SCANNER" "$AI_PID" "$DATABASE" "$OUTPUT"
