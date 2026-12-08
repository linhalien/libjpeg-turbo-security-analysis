#!/usr/bin/env bash
set -uo pipefail

OUT="tv2/results/phase7_crash_analysis/afl/tjloadimage"
LOGS="$OUT/logs"
INPUTS="/tmp/tjloadimage_crashes.txt"

BIN1590="tv2/build/v1590/repro_tjloadimage"
BIN2151="tv2/build/v2151/repro_tjloadimage"

mkdir -p "$LOGS"
CSV="$OUT/crash_replay.csv"

for bin in "$BIN1590" "$BIN2151"; do
    [[ -x "$bin" ]] || { echo "Missing ASan binary: $bin"; exit 1; }
done

[[ -s "$INPUTS" ]] || { echo "Crash list is empty"; exit 1; }

printf 'crash_file,sha256,version,pixel_format,status,exit_code,asan_signature\n' > "$CSV"

count=0
while IFS= read -r crash; do
    [[ -f "$crash" ]] || continue
    hash=$(sha256sum "$crash" | awk '{print $1}')
    name=$(basename "$crash")
    safe_name=${name//[:,]/_}

    for version in v1590 v2151; do
        if [[ "$version" == "v1590" ]]; then bin="$BIN1590"; else bin="$BIN2151"; fi

        for pf in gray rgb rgba; do
            log="$LOGS/${safe_name}_${version}_${pf}.log"

            set +e
            ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1" \
            UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
                timeout 10 "$bin" "$crash" "$pf" > "$log" 2>&1
            rc=$?
            set -e

            if grep -Eqi 'AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|Floating point exception|DEADLYSIGNAL' "$log"; then
                status="SANITIZER_ERROR"
            elif [[ "$rc" -eq 124 ]]; then
                status="TIMEOUT"
            elif [[ "$rc" -eq 0 || "$rc" -eq 1 ]]; then
                status="CLEAN_OR_REJECTED"
            else
                status="SIGNAL_OR_OTHER"
            fi

            sig=$(grep -m1 -E 'ERROR: AddressSanitizer|runtime error:|SUMMARY: AddressSanitizer|UndefinedBehaviorSanitizer' "$log" | tr ',' ';' || true)
            sig=${sig//\"/\'}
            printf '"%s",%s,%s,%s,%s,%s,"%s"\n' \
                "$name" "$hash" "$version" "$pf" "$status" "$rc" "$sig" >> "$CSV"

            count=$((count + 1))
            echo "[$count] $name | $version | $pf | $status (rc=$rc)"
        done
    done
done < "$INPUTS"

echo
echo "Replay complete: $count executions"
echo "CSV: $CSV"
echo "Logs: $LOGS"
