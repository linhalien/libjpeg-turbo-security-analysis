#!/usr/bin/env bash
# Full-repository static analysis pipeline for libjpeg-turbo v1.5.90 (vulnerable) vs v2.1.5.1 (patched)
# Runs Cppcheck (via deduplicated compile_commands.json) and Clang Static Analyzer (scan-build)
# across the entire C codebase (~120 files), plus records execution timing.
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
RESULTS_DIR="${ROOT_DIR}/static/results"
WORK_DIR="/tmp/static_work"

SCAN_BUILD_BIN="$(command -v scan-build || command -v scan-build-20 || command -v scan-build-18 || true)"
CLANG_BIN="$(command -v clang || command -v clang-20 || command -v clang-18 || true)"

if [[ -z "$SCAN_BUILD_BIN" || -z "$CLANG_BIN" ]]; then
    echo "[ERROR] Missing scan-build or clang in PATH" >&2
    exit 1
fi

echo "[*] Using Cppcheck:   $(cppcheck --version)"
echo "[*] Using scan-build: $SCAN_BUILD_BIN"
echo "[*] Using clang:      $CLANG_BIN"

mkdir -p "$RESULTS_DIR" "$WORK_DIR"
TIMING_CSV="$RESULTS_DIR/timing.csv"
echo "version,tool,scope,files_analyzed,seconds" > "$TIMING_CSV"

analyze_version() {
    local VERSION="$1"
    local TAG="$2"
    local SRC_DIR="$WORK_DIR/libjpeg-turbo-$TAG"
    local BUILD_DIR="$WORK_DIR/build-$TAG"
    local SB_BUILD_DIR="$WORK_DIR/sb-build-$TAG"
    local CPPCHECK_XML="$RESULTS_DIR/cppcheck_${TAG}.xml"
    local SCAN_OUT="$RESULTS_DIR/scan_build_${TAG}"

    echo "============================================================"
    echo "[*] Full-repo Static Analysis: libjpeg-turbo v${VERSION} (${TAG})"
    echo "============================================================"

    rm -rf "$SRC_DIR" "$BUILD_DIR" "$SB_BUILD_DIR" "$SCAN_OUT"
    git clone --depth 1 --branch "$VERSION" https://github.com/libjpeg-turbo/libjpeg-turbo.git "$SRC_DIR"

    # 1. Generate compile_commands.json for the whole repo and deduplicate by source file path
    mkdir -p "$BUILD_DIR"
    cd "$BUILD_DIR"
    cmake -DCMAKE_C_COMPILER="$CLANG_BIN" \
          -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
          -DWITH_TURBOJPEG=ON \
          -DWITH_SIMD=0 \
          -DENABLE_SHARED=0 \
          "$SRC_DIR" > /dev/null

    local FILE_COUNT
    FILE_COUNT=$(python3 - "$BUILD_DIR/compile_commands.json" "$BUILD_DIR/dedup_compile_commands.json" <<'EOF'
import json, os, sys

src_json, dst_json = sys.argv[1], sys.argv[2]
with open(src_json, "r", encoding="utf-8") as f:
    entries = json.load(f)

seen = {}
for e in entries:
    norm = os.path.normpath(e["file"])
    if norm not in seen:
        seen[norm] = e

with open(dst_json, "w", encoding="utf-8") as f:
    json.dump(list(seen.values()), f, indent=2)

print(len(seen))
EOF
)
    echo "[*] Deduplicated compile_commands.json: ${FILE_COUNT} unique C source files"

    # 2. Run Cppcheck across all unique compiled C files in the repo
    echo "[*] Running Cppcheck (full repo: ${FILE_COUNT} files)..."
    local t0 t1
    t0=$(date +%s)
    cppcheck --project="$BUILD_DIR/dedup_compile_commands.json" \
             --enable=warning,portability,style,performance \
             --inconclusive \
             --suppress=missingIncludeSystem \
             --xml --xml-version=2 \
             -j"$(nproc)" \
             2> "$CPPCHECK_XML" || true
    t1=$(date +%s)
    echo "v${VERSION},cppcheck,full_repo,${FILE_COUNT},$((t1 - t0))" >> "$TIMING_CSV"

    # 3. Run Clang Static Analyzer (scan-build) across the full CMake build
    echo "[*] Running Clang Static Analyzer (scan-build, full build)..."
    mkdir -p "$SCAN_OUT" "$SB_BUILD_DIR"
    cd "$SB_BUILD_DIR"

    # Safely check if alpha.security.ArrayBoundV2 exists (exact match, no partial substring match)
    local CHECKER_HELP
    CHECKER_HELP="$("$CLANG_BIN" -cc1 -analyzer-checker-help -analyzer-checker-help-alpha 2>/dev/null || true)"
    local EXTRA=()
    if echo "$CHECKER_HELP" | grep -Eq "^[[:space:]]+alpha\.security\.ArrayBoundV2([[:space:]]|$)"; then
        EXTRA+=(-enable-checker alpha.security.ArrayBoundV2)
    fi
    echo "    extra checkers: ${EXTRA[*]:-default_only}"

    t0=$(date +%s)
    "$SCAN_BUILD_BIN" \
        --use-analyzer="$CLANG_BIN" \
        -o "$SCAN_OUT" \
        "${EXTRA[@]}" \
        cmake -DWITH_TURBOJPEG=ON -DWITH_SIMD=0 -DENABLE_SHARED=0 "$SRC_DIR" > "$RESULTS_DIR/scan_build_${TAG}.log" 2>&1

    "$SCAN_BUILD_BIN" \
        --use-analyzer="$CLANG_BIN" \
        -o "$SCAN_OUT" \
        --html-title="libjpeg-turbo v${VERSION} Full Static Analysis" \
        "${EXTRA[@]}" \
        make -j"$(nproc)" >> "$RESULTS_DIR/scan_build_${TAG}.log" 2>&1 || true
    t1=$(date +%s)
    echo "v${VERSION},scan-build,full_repo,${FILE_COUNT},$((t1 - t0))" >> "$TIMING_CSV"

    # Remove Clang failure crash dumps to keep the repo clean
    find "$SCAN_OUT" -type d -name "failures" -exec rm -rf {} + 2>/dev/null || true

    # Quick summary
    python3 - "$CPPCHECK_XML" "$SCAN_OUT" "$VERSION" <<'EOF'
import glob, os, sys, xml.etree.ElementTree as ET

xml_path, scan_dir, ver = sys.argv[1], sys.argv[2], sys.argv[3]
root = ET.parse(xml_path).getroot()
errors = root.findall(".//errors/error")
by_sev = {}
for err in errors:
    sev = err.attrib.get("severity", "unknown")
    by_sev[sev] = by_sev.get(sev, 0) + 1

html_reports = glob.glob(os.path.join(scan_dir, "**", "report-*.html"), recursive=True)
print(f"[SUMMARY v{ver}] Cppcheck total: {len(errors)} {by_sev} | scan-build reports: {len(html_reports)}")
EOF
}

analyze_version "1.5.90" "v1590"
analyze_version "2.1.5.1" "v2151"

echo "[*] Done. Results saved to $RESULTS_DIR"
echo "    Next: python3 static/parse_results.py && python3 static/apply_triage.py"
