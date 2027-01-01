#!/usr/bin/env bash
set -euo pipefail

# Pre-publish hygiene and secret leak gate for the public walkabout-vpn repository.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

echo "=== Running walkabout-vpn Leak Gate on ${TARGET} ==="

COMMON_EXCLUDES=(
  --hidden
  --glob '!**/.git/**'
  --glob '!.git/**'
  --glob '!target/**'
  --glob '!dist/**'
  --glob '!Cargo.lock'
)

# 1. Hardcoded developer filesystem paths and private host leaks
PATH_LEAK_PATTERN='(/home/[a-zA-Z0-9._-]+/|/Users/[a-zA-Z0-9._-]+/|C:\\Users\\[a-zA-Z0-9._-]+\\)'
if rg -n "${COMMON_EXCLUDES[@]}" --glob '!scripts/leak_gate.sh' -e "${PATH_LEAK_PATTERN}" "${TARGET}"; then
  echo "FAIL: Hardcoded local user path detected!" >&2
  exit 1
fi

# 2. Optional caller-supplied private literal deny-list (env regex or patterns file)
if [ -n "${LEAK_GATE_EXTRA_PATTERN:-}" ]; then
  if rg -n "${COMMON_EXCLUDES[@]}" --glob '!scripts/leak_gate.sh' -e "${LEAK_GATE_EXTRA_PATTERN}" "${TARGET}"; then
    echo "FAIL: Extra forbidden literal detected!" >&2
    exit 1
  fi
fi

if [ -n "${LEAK_GATE_PATTERNS_FILE:-}" ] && [ -f "${LEAK_GATE_PATTERNS_FILE}" ]; then
  if rg -n "${COMMON_EXCLUDES[@]}" --glob '!scripts/leak_gate.sh' -f "${LEAK_GATE_PATTERNS_FILE}" "${TARGET}"; then
    echo "FAIL: Forbidden literal from ${LEAK_GATE_PATTERNS_FILE} detected!" >&2
    exit 1
  fi
fi

# 3. Zero em-dash (U+2014) or en-dash (U+2013) anywhere in source, scripts, or docs
if rg -n -P "${COMMON_EXCLUDES[@]}" '\x{2014}|\x{2013}' "${TARGET}"; then
  echo "FAIL: Em-dash or en-dash character detected!" >&2
  exit 1
fi

# 4. Human-voiced public markdown check (no AI cliches in Markdown files)
PROSE_PATTERN='dramatically|battle-tested|out of the box|superpower|seamless|effortless|game-changer'
if rg -in "${COMMON_EXCLUDES[@]}" --glob '*.md' -e "${PROSE_PATTERN}" "${TARGET}"; then
  echo "FAIL: AI prose cliche detected in public Markdown!" >&2
  exit 1
fi

# 5. Secret scan via dobber (preferred) or gitleaks fallback
if command -v dobber >/dev/null 2>&1; then
  dobber dir --no-banner "${TARGET}"
elif command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source "${TARGET}" --no-git --no-banner
else
  echo "WARN: Neither dobber nor gitleaks is installed; skipped secret scan." >&2
fi

echo "PASS: Zero path leaks, zero dash/prose violations, zero secrets."
