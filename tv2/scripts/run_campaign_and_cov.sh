#!/usr/bin/env bash
# TV2 Phase 6: v1.5.90 API fuzzing + hourly LLVM coverage.
# Usage: ./tv2/scripts/run_campaign_and_cov.sh <afl|hfuzz> <tjloadimage|tjdecompress2|skip_scanlines> <hours>

set -euo pipefail

FUZZER="${1:?Usage: $0 <afl|hfuzz> <tjloadimage|tjdecompress2|skip_scanlines> <hours>}"
TARGET="${2:?Usage: $0 <afl|hfuzz> <tjloadimage|tjdecompress2|skip_scanlines> <hours>}"
HOURS="${3:?Please specify campaign duration in hours}"

ROOT_DIR="${ROOT_DIR:-/workspace}"
TV2_DIR="${ROOT_DIR}/tv2"
BUILD_DIR="${TV2_DIR}/build/v1590"
RESULTS_DIR="${TV2_DIR}/results"
CSV_FILE="${RESULTS_DIR}/coverage/api_coverage.csv"

LLVM_PROFDATA_BIN="$(command -v llvm-profdata || command -v llvm-profdata-20 || command -v llvm-profdata-18 || command -v llvm-profdata-16 || true)"
LLVM_COV_BIN="$(command -v llvm-cov || command -v llvm-cov-20 || command -v llvm-cov-18 || command -v llvm-cov-16 || true)"
if [ -z "${LLVM_PROFDATA_BIN}" ] || [ -z "${LLVM_COV_BIN}" ]; then
    echo "[!] Missing llvm-profdata or llvm-cov in PATH" >&2
    exit 1
fi

case "${TARGET}" in
    tjloadimage) SEED_DIR="${TV2_DIR}/seeds/safe" ;;
    tjdecompress2) SEED_DIR="${TV2_DIR}/seeds/jpeg" ;;
    skip_scanlines) SEED_DIR="${TV2_DIR}/seeds/jpeg" ;;
    *)
        echo "[!] Unsupported target: ${TARGET}"
        echo "[!] TV2 campaign targets: tjloadimage, tjdecompress2, skip_scanlines"
        exit 1
        ;;
esac

case "${FUZZER}" in
    afl)
        FUZZ_BIN="${BUILD_DIR}/afl_${TARGET}"
        OUT_DIR="${RESULTS_DIR}/phase6_afl/${TARGET}_v1590"
        ;;
    hfuzz)
        FUZZ_BIN="${BUILD_DIR}/hfuzz_${TARGET}"
        OUT_DIR="${RESULTS_DIR}/phase6_hfuzz_rerun_4h/${TARGET}_v1590"
        ;;
    *)
        echo "[!] Fuzzer must be afl or hfuzz"
        exit 1
        ;;
esac

COV_BIN="${BUILD_DIR}/cov_${TARGET}"

for f in "${FUZZ_BIN}" "${COV_BIN}"; do
    if [ ! -x "${f}" ]; then
        echo "[!] Missing executable: ${f}"
        exit 1
    fi
done

if [ ! -d "${SEED_DIR}" ] || [ -z "$(find "${SEED_DIR}" -maxdepth 1 -type f -print -quit)" ]; then
    echo "[!] Seed directory is missing or empty: ${SEED_DIR}"
    exit 1
fi

RESUME_ARGS=()
if [ "${FUZZER}" = "afl" ] && [ -f "${OUT_DIR}/default/fuzzer_setup" ]; then
    RESUME_ARGS=(-)
elif [ -e "${OUT_DIR}" ] && [ -n "$(find "${OUT_DIR}" -mindepth 1 -print -quit)" ]; then
    echo "[!] Output directory exists; refusing to overwrite: ${OUT_DIR}"
    exit 1
fi

mkdir -p "$(dirname "${CSV_FILE}")" "${OUT_DIR}"

{
    flock -x 9
    if [ ! -f "${CSV_FILE}" ]; then
        echo "time_hour,tool,target,mode,execs_per_sec,line_cov_pct,region_cov_pct,branch_cov_pct,crashes_found,hangs_found" > "${CSV_FILE}"
    fi
} 9>"${CSV_FILE}.lock"

FUZZ_PID=""
cleanup() {
    if [ -n "${FUZZ_PID}" ]; then
        echo "[*] Stopping ${FUZZER} (PID ${FUZZ_PID})..."
        kill -INT "${FUZZ_PID}" 2>/dev/null || true
        wait "${FUZZ_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

if [ "${FUZZER}" = "afl" ]; then
    export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
    afl-fuzz -i "${RESUME_ARGS[0]:-${SEED_DIR}}" -o "${OUT_DIR}" -m none -t 3000+ \
        -- "${FUZZ_BIN}" &
    FUZZ_PID=$!
else
    CORPUS_DIR="${OUT_DIR}/corpus"
    CRASH_DIR="${OUT_DIR}/crashes"
    mkdir -p "${CORPUS_DIR}" "${CRASH_DIR}"
    cp -n "${SEED_DIR}"/* "${CORPUS_DIR}/"

    (
        cd "${OUT_DIR}"
        export LLVM_PROFILE_FILE="${OUT_DIR}/default-%p.profraw"
        script -q -f -c "honggfuzz -P --input '${CORPUS_DIR}' \
            --workspace '${OUT_DIR}/workspace' \
            --crashdir '${CRASH_DIR}' \
            --threads 1 --tmout_sigvtalrm --timeout 2 \
            -- '${FUZZ_BIN}'" "/tmp/tv2_hfuzz_${TARGET}.log"
    ) &
    FUZZ_PID=$!
fi

echo "[*] Started ${FUZZER}/${TARGET} v1.5.90 for ${HOURS} hour(s)"
echo "[*] Output: ${OUT_DIR}"

measure_hour() {
    local hr="$1"
    local prof_dir="/tmp/tv2_prof_${FUZZER}_${TARGET}_${hr}"
    mkdir -p "${prof_dir}"
    rm -f "${prof_dir}"/*

    local replay_files=()
    if [ "${FUZZER}" = "afl" ]; then
        for sub in queue crashes; do
            local d="${OUT_DIR}/default/${sub}"
            if [ -d "${d}" ]; then
                while IFS= read -r -d '' f; do replay_files+=("$f"); done \
                    < <(find "${d}" -maxdepth 1 -type f -name 'id:*' -print0)
            fi
        done
    else
        for d in "${CORPUS_DIR}" "${CRASH_DIR}"; do
            if [ -d "${d}" ]; then
                while IFS= read -r -d '' f; do replay_files+=("$f"); done \
                    < <(find "${d}" -maxdepth 1 -type f ! -name '*.log' -print0)
            fi
        done
    fi

    local chunk_size=200
    local idx=0
    while [ "${idx}" -lt "${#replay_files[@]}" ]; do
        LLVM_PROFILE_FILE="${prof_dir}/cov_%p_${idx}.profraw" \
            timeout 30 "${COV_BIN}" "${replay_files[@]:idx:chunk_size}" \
            >/dev/null 2>&1 || true
        idx=$((idx + chunk_size))
    done

    local line_cov="0.00" region_cov="0.00" branch_cov="0.00"
    if compgen -G "${prof_dir}/*.profraw" >/dev/null; then
        "${LLVM_PROFDATA_BIN}" merge -sparse "${prof_dir}"/*.profraw \
            -o "${prof_dir}/merged.profdata"
        local summary
        summary=$("${LLVM_COV_BIN}" report "${COV_BIN}" \
            -instr-profile="${prof_dir}/merged.profdata" | tail -n 1)
        region_cov=$(echo "${summary}" | awk '{for(i=1;i<=NF;i++) if($i~/%/) {print $i; exit}}' | tr -d '%')
        line_cov=$(echo "${summary}" | awk '{c=0; for(i=1;i<=NF;i++) if($i~/%/) {c++; if(c==3) {print $i; exit}}}' | tr -d '%')
        branch_cov=$(echo "${summary}" | awk '{c=0; for(i=1;i<=NF;i++) if($i~/%/) {c++; if(c==4) {print $i; exit}}}' | tr -d '%')
    fi

    local crashes=0 hangs=0 eps=0
    if [ "${FUZZER}" = "afl" ]; then
        local stats="${OUT_DIR}/default/fuzzer_stats"
        if [ -f "${stats}" ]; then
            crashes=$(awk -F: '/^saved_crashes/ {gsub(/ /,"",$2); print $2}' "${stats}")
            hangs=$(awk -F: '/^saved_hangs/ {gsub(/ /,"",$2); print $2}' "${stats}")
            eps=$(awk -F: '/^execs_per_sec/ {gsub(/ /,"",$2); print $2}' "${stats}")
        fi
    else
        crashes=$(find "${CRASH_DIR}" -maxdepth 1 -type f ! -name '*.log' | wc -l | xargs)
        eps=$(grep -oE 'Speed[[:space:]]*:[[:space:]]*[0-9]+/sec[[:space:]]+\[avg:[[:space:]]*[0-9]+\]' "/tmp/tv2_hfuzz_${TARGET}.log" |
            tail -n 1 | sed -E 's/.*\[avg:[[:space:]]*([0-9]+)\].*/\1/' || true)
        eps="${eps:-0}"
    fi

    {
        flock -x 9
        echo "${hr},${FUZZER},${TARGET},persistent,${eps},${line_cov},${region_cov},${branch_cov},${crashes},${hangs}" >> "${CSV_FILE}"
    } 9>"${CSV_FILE}.lock"
    echo "[+] Hour ${hr}: files=${#replay_files[@]}, line=${line_cov}%, branch=${branch_cov}%, crashes=${crashes}, hangs=${hangs}, execs/s=${eps}"
    rm -rf "${prof_dir}"
}

for ((h=1; h<=HOURS; h++)); do
    sleep 3600
    if ! kill -0 "${FUZZ_PID}" 2>/dev/null; then
        echo "[!] Fuzzer exited unexpectedly. Check /tmp/tv2_${FUZZER}_${TARGET}.log"
        exit 1
    fi
    measure_hour "${h}"
done

echo "[+] Campaign duration completed: ${FUZZER}/${TARGET}"
