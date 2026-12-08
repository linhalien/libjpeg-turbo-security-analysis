#!/usr/bin/env bash
# Replay all TV2 v1.5.90 crash artifacts against v2.1.5.1 ASan reproducers
# and produce tv2/results/cross_version_replay_v2151.md.
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
TV2_DIR="${ROOT_DIR}/tv2"
BUILD_DIR="${TV2_DIR}/build"
CAMP_DIR="${TV2_DIR}/results/campaigns"
OUT_MD="${TV2_DIR}/results/cross_version_replay_v2151.md"

total=0
reproduced_v2151=0

{
    echo "# Cross-Version Crash Replay: v1.5.90 -> v2.1.5.1"
    echo ""
    echo "| Campaign | Crash File | v1.5.90 Result | v2.1.5.1 Result |"
    echo "|---|---|---|---|"
} > "${OUT_MD}"

if [ -d "${CAMP_DIR}" ]; then
    for camp in "${CAMP_DIR}"/*; do
        [ -d "$camp" ] || continue
        cname=$(basename "$camp")
        if [[ "$cname" == *"tjloadimage"* ]]; then
            repro1590="${BUILD_DIR}/repro_tjloadimage_v1590"
            repro2151="${BUILD_DIR}/repro_tjloadimage_v2151"
            arg="gray"
        elif [[ "$cname" == *"skip_scanlines"* ]]; then
            repro1590="${BUILD_DIR}/repro_skip_scanlines_v1590"
            repro2151="${BUILD_DIR}/repro_skip_scanlines_v2151"
            arg="1"
        else
            continue
        fi

        while IFS= read -r -d '' cf; do
            fname=$(basename "$cf")
            [[ "$fname" == "README.txt" || "$fname" == *.log ]] && continue
            total=$((total + 1))

            set +e
            r1=$(ASAN_OPTIONS=detect_leaks=0 timeout 5 "${repro1590}" "$cf" "$arg" 2>&1)
            rc1=$?
            r2=$(ASAN_OPTIONS=detect_leaks=0 timeout 5 "${repro2151}" "$cf" "$arg" 2>&1)
            rc2=$?
            set -e

            s1="Clean (rc=${rc1})"
            echo "$r1" | grep -qE "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer)|Floating point" && s1="ASan/SIGFPE Crash"
            s2="Clean (rc=${rc2})"
            if echo "$r2" | grep -qE "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer)|Floating point"; then
                s2="STILL CRASHES!"
                reproduced_v2151=$((reproduced_v2151 + 1))
            fi
            echo "| ${cname} | \`${fname}\` | ${s1} | ${s2} |" >> "${OUT_MD}"
        done < <(find "$camp" -type f \( -path '*/crashes/id:*' -o -path '*/hfuzz_crashes/*' \) -print0)
    done
fi

{
    echo ""
    echo "**Summary:** ${total} crash artifacts replayed; ${reproduced_v2151} triggered sanitizer errors on v2.1.5.1."
} >> "${OUT_MD}"

echo "[+] Cross-version replay complete (${total} artifacts, ${reproduced_v2151} errors on v2.1.5.1). Report: ${OUT_MD}"
