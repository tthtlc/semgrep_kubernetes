#!/usr/bin/env bash
# Usage: ./myrun.sh [SCAN_DIR] [REPORT_JSON]
#   SCAN_DIR     source tree to scan   (default: vuln_directory)
#   REPORT_JSON  report output path    (default: out/semgrep_report.json)
#
# Exit codes: 0 = no findings, 1 = findings present, 2 = scanner error.
set -euo pipefail

# Run from the script's own directory so the relative paths below work
# regardless of where the script is invoked from (including via symlink).
cd "$(dirname "$(readlink -f "$0")")"

target="${1:-vuln_directory}"
report="${2:-out/semgrep_report.json}"

if ! command -v semgrep >/dev/null 2>&1; then
  echo "[x] semgrep not found on PATH" >&2
  exit 2
fi

if [ ! -d "$target" ]; then
  echo "[x] scan target does not exist: $target" >&2
  echo "    usage: $0 [SCAN_DIR] [REPORT_JSON]" >&2
  exit 2
fi

go build -o scanner .
mkdir -p "$(dirname "$report")"

echo "[*] Scanning: $target"
./scanner \
  --patterns vuln_pattern.md \
  --patterns patterns_100.md \
  --dir "$target" \
  --out "$report"

# Docker alternative:
#docker build -t k8s-vuln-scanner .
#docker run --rm -v "$(pwd)/$target:/src:ro" -v "$(pwd)/$(dirname "$report"):/out" k8s-vuln-scanner
