#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Verify that every key setting in kernel/config/vestara.fragment survived
# `make olddefconfig` inside the kernel build tree's `.config`.

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <path-to-.config> <path-to-vestara.fragment>" >&2
    exit 1
fi

DOT_CONFIG="$1"
FRAGMENT="$2"

[[ -f "${DOT_CONFIG}" ]] || { echo "ERROR: .config not found: ${DOT_CONFIG}" >&2; exit 1; }
[[ -f "${FRAGMENT}" ]]   || { echo "ERROR: fragment not found: ${FRAGMENT}" >&2; exit 1; }

failures=0

while IFS= read -r raw_line; do
    line="${raw_line%%#*}"
    line="$(echo "${line}" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
    [[ -z "${line}" ]] && continue

    key="${line%%=*}"
    val="${line#*=}"

    if [[ "${val}" == "n" ]]; then
        if grep -qE "^${key}=[ym]" "${DOT_CONFIG}"; then
            echo "FAIL: ${key} is enabled in ${DOT_CONFIG}, expected disabled (=n)" >&2
            failures=$((failures + 1))
        else
            echo "  OK: ${key} is disabled"
        fi
    elif [[ "${val}" == "m" || "${val}" == "y" ]]; then
        # Accept =y when fragment requested =m (built-in satisfies module requirement)
        if grep -qE "^${key}=(${val}|y)" "${DOT_CONFIG}"; then
            actual="$(grep -E "^${key}=" "${DOT_CONFIG}" | head -n1)"
            echo "  OK: ${actual}"
        else
            echo "FAIL: expected ${key}=${val} (or =y) in ${DOT_CONFIG}" >&2
            failures=$((failures + 1))
        fi
    else
        if grep -qF "${key}=${val}" "${DOT_CONFIG}"; then
            echo "  OK: ${key}=${val}"
        else
            echo "FAIL: expected ${key}=${val} in ${DOT_CONFIG}" >&2
            failures=$((failures + 1))
        fi
    fi
done < "${FRAGMENT}"

if ((failures > 0)); then
    echo "ERROR: ${failures} kernel config fragment check(s) failed." >&2
    exit 1
fi

echo "==> All vestara.fragment options verified in ${DOT_CONFIG}."
