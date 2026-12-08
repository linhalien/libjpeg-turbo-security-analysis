#!/usr/bin/env bash
# Baseline PoC verification: v1.5.90 MUST fail (ASan/UBSan crash or hang), v2.1.5.1 MUST stay clean.
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
POC_DIR="${ROOT_DIR}/seeds/poc_targeted"
LOGS_DIR="${ROOT_DIR}/results/poc_verify_logs"
BUILD_DIR="${ROOT_DIR}/build"

mkdir -p "${POC_DIR}" "${LOGS_DIR}"

if [ ! -f "${POC_DIR}/poc_cve_2018_14498.bmp" ]; then
    echo "[*] Generating deterministic CLI PoCs..."
    python3 "${ROOT_DIR}/scripts/generate_cli_pocs.py" --root "${ROOT_DIR}"
fi

echo "=== TV1 CLI Baseline PoC Verification (v1.5.90 vs v2.1.5.1) ==="
printf "%-26s | %-12s | %-22s | %-22s\n" "PoC File" "Target CLI" "v1.5.90 Result" "v2.1.5.1 Result"
printf "%-26s-+-%-12s-+-%-22s-+-%-22s\n" "--------------------------" "------------" "----------------------" "----------------------"

verify_one() {
    local poc_name="$1"
    local tool="$2"
    local extra_flags="$3"
    local expect_hang="$4"
    local poc_path="${POC_DIR}/${poc_name}"

    if [ ! -f "${poc_path}" ]; then
        printf "%-26s | %-12s | %-22s | %-22s\n" "${poc_name}" "${tool}" "SKIP (missing PoC)" "SKIP (missing PoC)"
        return 0
    fi

    local bin_1590="${BUILD_DIR}/${tool}_v1590_asan"
    local bin_2151="${BUILD_DIR}/${tool}_v2151_asan"
    local log_1590="${LOGS_DIR}/v1590_${poc_name}.log"
    local log_2151="${LOGS_DIR}/v2151_${poc_name}.log"

    set +e
    # shellcheck disable=SC2086
    timeout 3 "${bin_1590}" ${extra_flags} -outfile /dev/null "${poc_path}" > "${log_1590}" 2>&1
    local rc_1590=$?

    # shellcheck disable=SC2086
    timeout 3 "${bin_2151}" ${extra_flags} -outfile /dev/null "${poc_path}" > "${log_2151}" 2>&1
    local rc_2151=$?
    set -e

    local res_1590="NO CRASH (rc=${rc_1590})"
    if [ "${expect_hang}" = "1" ] && [ "${rc_1590}" -eq 124 ]; then
        res_1590="HANG/TIMEOUT (PASS)"
    elif grep -qE "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:" "${log_1590}"; then
        res_1590="ASAN/UBSAN HIT (PASS)"
    fi

    local res_2151="CLEAN (PASS, rc=${rc_2151})"
    if [ "${rc_2151}" -eq 124 ]; then
        res_2151="UNEXPECTED HANG!"
    elif grep -qE "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:" "${log_2151}"; then
        res_2151="UNEXPECTED CRASH!"
    fi

    printf "%-26s | %-12s | %-22s | %-22s\n" "${poc_name}" "${tool}" "${res_1590}" "${res_2151}"
}

verify_one "poc_cve_2018_14498.bmp" "cjpeg" "" "0"
verify_one "poc_cve_2020_13790.ppm" "cjpeg" "" "0"
verify_one "poc_cve_2018_11813.tga" "cjpeg" "-targa" "1"
verify_one "poc_cve_2018_19664.jpg" "djpeg" "-bmp -colors 256" "0"
verify_one "poc_cve_2020_17541.jpg" "jpegtran" "-rotate 90" "0"

echo ""
echo "[+] Verification logs saved under ${LOGS_DIR}"
