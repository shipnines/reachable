#!/usr/bin/env bash
# Usage: assert.sh REPORT.json EXPECTED_FILE [FORBIDDEN_FILE]
# Fails if any ID listed in EXPECTED_FILE is missing from the report, or any
# ID in FORBIDDEN_FILE is present. One finding ID per line; # comments ok.
set -euo pipefail

report=$1
expected=$2
forbidden=${3:-}

if ! jq -e '.tool == "reachable"' "$report" > /dev/null; then
  echo "not a reachable JSON report: $report" >&2
  exit 1
fi

found=$(jq -r '.results[].findings[]?.id' "$report" | sort -u)
echo "findings in $report:"
echo "$found" | sed 's/^/  /'
echo "check statuses:"
jq -r '.results[] | "  \(.check): \(.status) \(.note // "")"' "$report"

fail=0
ids() { grep -v '^\s*#' "$1" | sed 's/\s*#.*//' | grep -v '^\s*$' || true; }

while read -r id; do
  if ! grep -qxF "$id" <<< "$found"; then
    echo "MISSING expected finding: $id" >&2
    fail=1
  fi
done < <(ids "$expected")

if [[ -n "$forbidden" ]]; then
  while read -r id; do
    if grep -qxF "$id" <<< "$found"; then
      echo "UNEXPECTED finding: $id" >&2
      fail=1
    fi
  done < <(ids "$forbidden")
fi

if [[ $fail -ne 0 ]]; then
  exit 1
fi
echo "OK: all expectations met"
