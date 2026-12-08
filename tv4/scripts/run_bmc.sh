#!/usr/bin/env bash
# Run ESBMC and CBMC bounded model checkers (--unwind 8) on all 5 CVE harnesses
# for both unpatched (v1.5.90 logic) and patched (v2.1.5.1 -DPATCHED logic).
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
TV4_DIR="${ROOT_DIR}/tv4"
HARNESS_DIR="${TV4_DIR}/harnesses"
LOGS_DIR="${TV4_DIR}/results/bmc_logs"
SUMMARY_CSV="${TV4_DIR}/results/bmc_summary.csv"
UNWIND="${BMC_UNWIND:-8}"
TIMEOUT_SEC="${BMC_TIMEOUT:-1800}"

mkdir -p "${LOGS_DIR}"
echo "tool,harness,cve,cwe,version,result,seconds,log_file" > "${SUMMARY_CSV}"

HARNESSES=(
    "cve_2018_1152_divzero.c:CVE-2018-1152:CWE-369"
    "cve_2018_20330_intoverflow.c:CVE-2018-20330:CWE-190"
    "cve_2018_14498_bmp_oob.c:CVE-2018-14498:CWE-125"
    "cve_2020_13790_ppm_oob.c:CVE-2020-13790:CWE-125"
    "cve_2021_46822_ppm16_oob.c:CVE-2021-46822:CWE-787"
)

HAVE_ESBMC=0
HAVE_CBMC=0
command -v esbmc >/dev/null 2>&1 && HAVE_ESBMC=1
command -v cbmc  >/dev/null 2>&1 && HAVE_CBMC=1

echo "[*] ESBMC available: ${HAVE_ESBMC} | CBMC available: ${HAVE_CBMC} | unwind=${UNWIND}"
if [ "${HAVE_ESBMC}" = "0" ] && [ "${HAVE_CBMC}" = "0" ]; then
    echo "[ERROR] Neither esbmc nor cbmc found in PATH. Build docker/Dockerfile.tv4 first." >&2
    exit 1
fi

run_one() {
    local tool="$1"
    local src_file="$2"
    local cve="$3"
    local cwe="$4"
    local ver_label="$5"
    local extra_def="$6"
    local log_name="${tool}_${src_file%.c}_${ver_label}.log"
    local log_path="${LOGS_DIR}/${log_name}"

    local t0 t1 elapsed rc status="UNKNOWN"
    t0=$(date +%s)
    set +e
    if [ "${tool}" = "esbmc" ]; then
        # shellcheck disable=SC2086
        timeout "${TIMEOUT_SEC}" esbmc "${HARNESS_DIR}/${src_file}" \
            -I "${HARNESS_DIR}" ${extra_def} \
            --unwind "${UNWIND}" \
            --bounds-check --pointer-check --div-by-zero-check --overflow-check \
            > "${log_path}" 2>&1
        rc=$?
    else
        # shellcheck disable=SC2086
        timeout "${TIMEOUT_SEC}" cbmc "${HARNESS_DIR}/${src_file}" \
            -I "${HARNESS_DIR}" ${extra_def} \
            --unwind "${UNWIND}" \
            --bounds-check --pointer-check --div-by-zero-check --signed-overflow-check \
            > "${log_path}" 2>&1
        rc=$?
    fi
    set -e
    t1=$(date +%s)
    elapsed=$((t1 - t0))

    if [ "${rc}" -eq 124 ]; then
        status="TIMEOUT"
    elif grep -q "VERIFICATION FAILED" "${log_path}"; then
        status="VERIFICATION_FAILED (Counterexample)"
    elif grep -q "VERIFICATION SUCCESSFUL" "${log_path}"; then
        status="VERIFICATION_SUCCESSFUL"
    else
        status="ERROR_OR_UNKNOWN (rc=${rc})"
    fi

    printf "%-6s | %-28s | %-14s | %-8s | %-34s | %3ss\n" \
        "${tool}" "${src_file}" "${cve}" "${ver_label}" "${status}" "${elapsed}"
    echo "${tool},${src_file},${cve},${cwe},${ver_label},${status},${elapsed},${log_name}" >> "${SUMMARY_CSV}"
}

printf "%-6s | %-28s | %-14s | %-8s | %-34s | %s\n" \
    "Tool" "Harness" "CVE" "Version" "Result" "Time"
printf "%-6s-+-%-28s-+-%-14s-+-%-8s-+-%-34s-+----- \n" \
    "------" "----------------------------" "--------------" "--------" "----------------------------------"

for entry in "${HARNESSES[@]}"; do
    IFS=: read -r src cve cwe <<< "${entry}"
    if [ "${HAVE_ESBMC}" = "1" ]; then
        run_one "esbmc" "${src}" "${cve}" "${cwe}" "v1.5.90"  "-D__ESBMC__"
        run_one "esbmc" "${src}" "${cve}" "${cwe}" "v2.1.5.1" "-D__ESBMC__ -DPATCHED"
    fi
    if [ "${HAVE_CBMC}" = "1" ]; then
        run_one "cbmc"  "${src}" "${cve}" "${cwe}" "v1.5.90"  ""
        run_one "cbmc"  "${src}" "${cve}" "${cwe}" "v2.1.5.1" "-DPATCHED"
    fi
done

echo ""
echo "[+] Summary CSV: ${SUMMARY_CSV}"
echo "[+] Counterexample logs: ${LOGS_DIR}"
