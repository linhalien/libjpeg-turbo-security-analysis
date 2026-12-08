#!/usr/bin/env bash
# Build all binary variants for libjpeg-turbo v1.5.90 (vulnerable) and v2.1.5.1 (patched):
#   cjpeg, djpeg, jpegtran across ASan+UBSan, AFL++ LTO+ASan+UBSan, CMPLOG, and LLVM coverage (-O0).
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
TARGETS_DIR="${ROOT_DIR}/targets"
BUILD_DIR="${ROOT_DIR}/build"
LOGS_DIR="${ROOT_DIR}/results/poc_verify_logs"

mkdir -p "${TARGETS_DIR}" "${BUILD_DIR}" "${LOGS_DIR}"

# 1. Download libjpeg-turbo v1.5.90 and v2.1.5.1 if not present
cd "${TARGETS_DIR}"
if [ ! -d "libjpeg-turbo-1.5.90" ]; then
    echo "[*] Downloading libjpeg-turbo 1.5.90..."
    wget -q https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/1.5.90.tar.gz -O 1.5.90.tar.gz
    tar -xzf 1.5.90.tar.gz
fi

if [ ! -d "libjpeg-turbo-2.1.5.1" ]; then
    echo "[*] Downloading libjpeg-turbo 2.1.5.1..."
    wget -q https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/2.1.5.1.tar.gz -O 2.1.5.1.tar.gz
    tar -xzf 2.1.5.1.tar.gz
fi

# 2. Verify ChangeLog.md in v2.1.5.1 for all 9 target CVEs
echo "[*] Checking ChangeLog.md in v2.1.5.1 for target CVEs..."
grep -iE "1152|14498|11813|20330|19664|17541|13790|35538|46822|CVE-" "${TARGETS_DIR}/libjpeg-turbo-2.1.5.1/ChangeLog.md" \
    > "${LOGS_DIR}/changelog_check.txt" || true
echo "    Saved to ${LOGS_DIR}/changelog_check.txt"

copy_cli_bins() {
    local bdir="$1"
    local suffix="$2"
    for bin in cjpeg djpeg jpegtran; do
        if [ -f "${bdir}/${bin}-static" ]; then
            cp "${bdir}/${bin}-static" "${BUILD_DIR}/${bin}${suffix}"
        elif [ -f "${bdir}/${bin}" ]; then
            cp "${bdir}/${bin}" "${BUILD_DIR}/${bin}${suffix}"
        else
            echo "[!] Error: ${bin} binary not found in ${bdir}"
            exit 1
        fi
    done
}

# 3. Build Baseline ASan + UBSan (v1.5.90 and v2.1.5.1)
echo "[*] Building v1.5.90 Baseline (ASan + UBSan)..."
mkdir -p "${BUILD_DIR}/v1590_asan" && cd "${BUILD_DIR}/v1590_asan"
CC=clang CXX=clang++ \
CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
cmake "${TARGETS_DIR}/libjpeg-turbo-1.5.90" -DENABLE_SHARED=0 -DWITH_SIMD=0
make -j"$(nproc)"
copy_cli_bins "${BUILD_DIR}/v1590_asan" "_v1590_asan"

echo "[*] Building v2.1.5.1 Patched Baseline (ASan + UBSan)..."
mkdir -p "${BUILD_DIR}/v2151_asan" && cd "${BUILD_DIR}/v2151_asan"
CC=clang CXX=clang++ \
CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
cmake "${TARGETS_DIR}/libjpeg-turbo-2.1.5.1" -DENABLE_SHARED=0 -DWITH_SIMD=0
make -j"$(nproc)"
copy_cli_bins "${BUILD_DIR}/v2151_asan" "_v2151_asan"

# 4. Build AFL++ LTO + ASan + UBSan (v1.5.90)
echo "[*] Building v1.5.90 AFL++ LTO + ASan + UBSan..."
mkdir -p "${BUILD_DIR}/v1590_afl_asan" && cd "${BUILD_DIR}/v1590_afl_asan"
AFL_USE_ASAN=1 AFL_USE_UBSAN=1 CC=afl-clang-lto CXX=afl-clang-lto++ \
cmake "${TARGETS_DIR}/libjpeg-turbo-1.5.90" -DENABLE_SHARED=0 -DWITH_SIMD=0
make -j"$(nproc)"
copy_cli_bins "${BUILD_DIR}/v1590_afl_asan" "_v1590_afl"

# 5. Build AFL++ CMPLOG (v1.5.90, without ASan for speed)
echo "[*] Building v1.5.90 AFL++ CMPLOG..."
mkdir -p "${BUILD_DIR}/v1590_cmplog" && cd "${BUILD_DIR}/v1590_cmplog"
AFL_LLVM_CMPLOG=1 CC=afl-clang-lto CXX=afl-clang-lto++ \
cmake "${TARGETS_DIR}/libjpeg-turbo-1.5.90" -DENABLE_SHARED=0 -DWITH_SIMD=0
make -j"$(nproc)"
copy_cli_bins "${BUILD_DIR}/v1590_cmplog" "_v1590_cmplog"

# 6. Build LLVM Coverage Binaries (*_cov, -O0 for consistent cross-team llvm-cov)
echo "[*] Building v1.5.90 Coverage Binaries (*_cov)..."
mkdir -p "${BUILD_DIR}/v1590_cov" && cd "${BUILD_DIR}/v1590_cov"
CC=clang CXX=clang++ \
CFLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g" \
CXXFLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g" \
cmake "${TARGETS_DIR}/libjpeg-turbo-1.5.90" -DENABLE_SHARED=0 -DWITH_SIMD=0
make -j"$(nproc)"
copy_cli_bins "${BUILD_DIR}/v1590_cov" "_cov"

echo "[+] All CLI binaries built successfully in ${BUILD_DIR}:"
ls -lh "${BUILD_DIR}"/cjpeg_* "${BUILD_DIR}"/djpeg_* "${BUILD_DIR}"/jpegtran_*
