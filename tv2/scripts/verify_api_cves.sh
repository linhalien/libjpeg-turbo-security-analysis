#!/usr/bin/env bash
set -uo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
TV2_DIR="${ROOT_DIR}/tv2"
BUILD_DIR="${TV2_DIR}/build"
POC_DIR="${TV2_DIR}/seeds/poc_targeted"
LOGS_DIR="${TV2_DIR}/results/poc_verify_logs"

mkdir -p "${LOGS_DIR}/v1590" "${LOGS_DIR}/v2151"

run_case() {
    local version="$1"
    local cve="$2"
    local binary="$3"
    local input="$4"
    local arg="$5"
    local bin="${BUILD_DIR}/${version}/${binary}"
    local log="${LOGS_DIR}/${version}/${cve}.log"
    local rc

    {
        echo "CVE: ${cve}"
        echo "Version: ${version}"
        echo "Binary: ${bin}"
        echo "Input: ${input}"
        echo "Argument: ${arg}"
        echo "Date: $(date -Is)"
        echo "----------------------------------------"
    } > "${log}"

    if [[ ! -x "${bin}" ]]; then
        echo "RESULT: BINARY_MISSING" | tee -a "${log}"
        return
    fi

    if [[ ! -f "${input}" ]]; then
        echo "RESULT: INPUT_MISSING" | tee -a "${log}"
        return
    fi

    set +e
    ASAN_OPTIONS=detect_leaks=0 timeout 10s \
        "${bin}" "${input}" "${arg}" >> "${log}" 2>&1
    rc=$?
    set -e

    {
        echo "----------------------------------------"
        echo "EXIT_CODE: ${rc}"

        if grep -qE 'ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:' "${log}"; then
            echo "RESULT: SANITIZER_REPORTED"
        elif [[ ${rc} -eq 124 ]]; then
            echo "RESULT: TIMEOUT"
        elif [[ ${rc} -eq 0 ]]; then
            echo "RESULT: CLEAN_EXIT"
        else
            echo "RESULT: NONZERO_EXIT"
        fi
    } | tee -a "${log}"
}

echo "=== TV2 CVE verification: v1.5.90 and v2.1.5.1 ==="

for version in v1590 v2151; do
    run_case "$version" "CVE-2018-1152" \
        repro_tjloadimage "${POC_DIR}/poc_cve_2018_1152.bmp" rgba

    run_case "$version" "CVE-2018-20330" \
        repro_tjloadimage "${POC_DIR}/poc_cve_2018_20330.bmp" rgba

    run_case "$version" "CVE-2021-46822" \
        repro_tjloadimage "${POC_DIR}/poc_cve_2021_46822.ppm" gray

    run_case "$version" "CVE-2020-35538" \
        repro_skip_scanlines "${POC_DIR}/poc_cve_2020_35538.jpg" 1
done

echo
echo "[+] Logs saved to: ${LOGS_DIR}"
find "${LOGS_DIR}" -type f -name '*.log' -print | sort
