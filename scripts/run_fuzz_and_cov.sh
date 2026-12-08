#!/usr/bin/env bash
# Run AFL++ CLI fuzzing on libjpeg-turbo v1.5.90 and measure hourly LLVM coverage (-O0).
# Usage: ./scripts/run_fuzz_and_cov.sh <cjpeg|cjpeg_targa|djpeg|jpegtran> <unguided|near_poc> [hours]
set -euo pipefail

TARGET="${1:-cjpeg}"
MODE="${2:-unguided}"
HOURS="${3:-5}"

ROOT_DIR="${ROOT_DIR:-/workspace}"
CSV_FILE="${ROOT_DIR}/results/cli_coverage.csv"

case "${TARGET}" in
    cjpeg)
        BIN_BASE="cjpeg"
        EXTRA_FLAGS="-outfile /dev/null @@"
        BASE_SEEDS="${ROOT_DIR}/seeds/cjpeg"
        ;;
    cjpeg_targa)
        BIN_BASE="cjpeg"
        EXTRA_FLAGS="-targa -outfile /dev/null @@"
        BASE_SEEDS="${ROOT_DIR}/seeds/cjpeg_targa"
        ;;
    djpeg)
        BIN_BASE="djpeg"
        EXTRA_FLAGS="-bmp -colors 256 -outfile /dev/null @@"
        BASE_SEEDS="${ROOT_DIR}/seeds/jpeg"
        ;;
    jpegtran)
        BIN_BASE="jpegtran"
        EXTRA_FLAGS="-rotate 90 -outfile /dev/null @@"
        BASE_SEEDS="${ROOT_DIR}/seeds/jpeg"
        ;;
    *)
        echo "Usage: $0 <cjpeg|cjpeg_targa|djpeg|jpegtran> <unguided|near_poc> [hours]"
        exit 1
        ;;
esac

FUZZ_BIN="${ROOT_DIR}/build/${BIN_BASE}_v1590_afl"
CMPLOG_BIN="${ROOT_DIR}/build/${BIN_BASE}_v1590_cmplog"
COV_BIN="${ROOT_DIR}/build/${BIN_BASE}_cov"

if [ "${MODE}" = "unguided" ]; then
    INPUT_DIR="${BASE_SEEDS}"
elif [ "${MODE}" = "near_poc" ]; then
    # Use non-crashing near-PoCs (never raw crashing PoCs, which AFL++ skips on dry-run)
    INPUT_DIR="${ROOT_DIR}/seeds/combined_${TARGET}_near_poc"
    mkdir -p "${INPUT_DIR}"
    rm -f "${INPUT_DIR}"/*
    cp -f "${BASE_SEEDS}"/* "${INPUT_DIR}/"
    cp -f "${ROOT_DIR}/seeds/near_poc"/* "${INPUT_DIR}/" 2>/dev/null || true
else
    echo "Usage: $0 <cjpeg|cjpeg_targa|djpeg|jpegtran> <unguided|near_poc> [hours]"
    exit 1
fi

OUT_DIR="${ROOT_DIR}/results/out_${TARGET}_${MODE}"
mkdir -p "$(dirname "${CSV_FILE}")" "${OUT_DIR}"

if [ ! -f "${CSV_FILE}" ]; then
    echo "time_hour,tool,target,mode,execs_per_sec,line_cov_pct,region_cov_pct,branch_cov_pct,crashes_found,hangs_found" > "${CSV_FILE}"
fi

export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
echo "[*] Starting AFL++ target=${TARGET} mode=${MODE} for ${HOURS}h..."
# shellcheck disable=SC2086
afl-fuzz -i "${INPUT_DIR}" -o "${OUT_DIR}" -c "${CMPLOG_BIN}" -m none -- "${FUZZ_BIN}" ${EXTRA_FLAGS} >/tmp/afl_${TARGET}_${MODE}.log 2>&1 &
AFL_PID=$!

cleanup() {
    echo "[*] Stopping AFL++ (PID ${AFL_PID})..."
    kill "${AFL_PID}" 2>/dev/null || true
}
trap cleanup EXIT

measure_coverage() {
    local hr="$1"
    local prof_dir="/tmp/prof_${TARGET}_${MODE}_${hr}"
    mkdir -p "${prof_dir}"
    rm -f "${prof_dir}"/*

    # Replay BOTH queue and crashes so crash-only paths are counted in coverage
    for sub in queue crashes; do
        local sdir="${OUT_DIR}/default/${sub}"
        if [ -d "${sdir}" ]; then
            for seed in "${sdir}"/id:*; do
                [ -f "$seed" ] || continue
                local cmd_flags="${EXTRA_FLAGS//@@/$seed}"
                # shellcheck disable=SC2086
                LLVM_PROFILE_FILE="${prof_dir}/cov_%p.profraw" timeout 3 "${COV_BIN}" ${cmd_flags} >/dev/null 2>&1 || true
            done
        fi
    done

    local line_cov="0.00"
    local region_cov="0.00"
    local branch_cov="0.00"
    if compgen -G "${prof_dir}/*.profraw" > /dev/null; then
        llvm-profdata merge -sparse "${prof_dir}"/*.profraw -o "${prof_dir}/merged.profdata"
        local summary
        summary=$(llvm-cov report "${COV_BIN}" -instr-profile="${prof_dir}/merged.profdata" | tail -n 1)
        region_cov=$(echo "${summary}" | awk '{for(i=1;i<=NF;i++) if($i ~ /%/) {print $i; exit}}' | tr -d '%')
        line_cov=$(echo "${summary}" | awk '{c=0; for(i=1;i<=NF;i++) if($i ~ /%/) {c++; if(c==3) {print $i; exit}}}' | tr -d '%')
        branch_cov=$(echo "${summary}" | awk '{c=0; for(i=1;i<=NF;i++) if($i ~ /%/) {c++; if(c==4) {print $i; exit}}}' | tr -d '%')
    fi

    local crashes=0
    local hangs=0
    local eps=0
    if [ -f "${OUT_DIR}/default/fuzzer_stats" ]; then
        crashes=$(grep "^saved_crashes" "${OUT_DIR}/default/fuzzer_stats" | awk -F: '{print $2}' | xargs || echo 0)
        hangs=$(grep "^saved_hangs" "${OUT_DIR}/default/fuzzer_stats" | awk -F: '{print $2}' | xargs || echo 0)
        eps=$(grep "^execs_per_sec" "${OUT_DIR}/default/fuzzer_stats" | awk -F: '{print $2}' | xargs || echo 0)
    fi

    echo "${hr},afl++,${TARGET},${MODE},${eps},${line_cov},${region_cov},${branch_cov},${crashes},${hangs}" >> "${CSV_FILE}"
    echo "[+] Hour ${hr} (${TARGET}/${MODE}): line=${line_cov}%, branch=${branch_cov}%, crashes=${crashes}, hangs=${hangs}, execs/s=${eps}"
    rm -rf "${prof_dir}"
}

for ((h=1; h<=HOURS; h++)); do
    sleep 3600
    measure_coverage "${h}"
done
