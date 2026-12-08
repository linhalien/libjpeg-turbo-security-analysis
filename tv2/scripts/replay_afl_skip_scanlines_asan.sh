#!/usr/bin/env bash
set -uo pipefail

TARGET="skip_scanlines"
ROOT="tv2/results/phase6_afl"
OUT="tv2/results/phase7_crash_analysis/afl/${TARGET}"
LOGS="$OUT/logs"

BIN1590="tv2/build/v1590/repro_skip_scanlines"
BIN2151="tv2/build/v2151/repro_skip_scanlines"

mkdir -p "$LOGS"
CSV="$OUT/crash_replay.csv"
SUMMARY="$OUT/summary.md"

for bin in "$BIN1590" "$BIN2151"; do
    if [[ ! -x "$bin" ]]; then
        echo "ERROR: Không tìm thấy binary executable: $bin"
        exit 1
    fi
done

printf 'target,crash_file,sha256,version,status,exit_code,asan_signature\n' > "$CSV"

declare -A SEEN
total=0
unique=0

while IFS= read -r -d '' crash; do
    hash=$(sha256sum "$crash" | awk '{print $1}')
    [[ -n "${SEEN[$hash]+x}" ]] && continue
    SEEN[$hash]=1
    unique=$((unique + 1))
    name=$(basename "$crash")
    total=$((total + 1))

    echo "[$total] Replaying $name ($hash)"

    for version in v1590 v2151; do
        if [[ "$version" == "v1590" ]]; then
            bin="$BIN1590"
        else
            bin="$BIN2151"
        fi

        log="$LOGS/${name}_${version}.log"

        set +e
        ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1" \
            timeout 10 "$bin" "$crash" 1 > "$log" 2>&1
        rc=$?
        set -e

        if grep -Eqi 'AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|Floating point exception|DEADLYSIGNAL' "$log"; then
            status="SANITIZER_ERROR"
        elif [[ "$rc" -eq 124 ]]; then
            status="TIMEOUT"
        elif [[ "$rc" -eq 0 ]]; then
            status="CLEAN"
        else
            status="SIGNAL_OR_OTHER"
        fi

        signature=$(grep -m1 -E 'ERROR: AddressSanitizer|runtime error:|UndefinedBehaviorSanitizer|SUMMARY: AddressSanitizer' "$log" | tr ',' ';' || true)
        signature=${signature:-"-"}
        signature=${signature//\"/\'}

        printf '%s,%s,%s,%s,%s,%s,"%s"\n' \
            "$TARGET" "$name" "$hash" "$version" "$status" "$rc" "$signature" >> "$CSV"
        echo "    $version: $status (exit=$rc)"
    done
done < <(
    find "$ROOT" -type f \
        -path '*/skip_scanlines*/default/crashes*/*' \
        ! -name README.txt ! -name '*.log' -print0 2>/dev/null
)

{
    echo "# AFL skip_scanlines – ASan crash replay"
    echo
    echo "- Unique crash inputs replayed: $unique"
    echo "- Replay executions: $((unique * 2))"
    echo "- Versions: v1.5.90 and v2.1.5.1"
    echo "- CSV: \`crash_replay.csv\`"
    echo "- Logs: \`logs/\`"
    echo
    echo "## Results by version and status"
    echo '```'
    awk -F, 'NR>1 {count[$4 FS $5]++} END {for (k in count) print k, count[k]}' "$CSV" | sort
    echo '```'
    echo
    echo "## Notes"
    echo "- SANITIZER_ERROR indicates sanitizer output; it does not by itself identify a CVE."
    echo "- Review stack traces and compare affected functions before assigning CVE IDs."
} > "$SUMMARY"

echo
echo "=== REPLAY COMPLETE ==="
echo "Unique crash inputs: $unique"
echo "CSV: $CSV"
echo "Summary: $SUMMARY"
echo "Logs: $LOGS"
