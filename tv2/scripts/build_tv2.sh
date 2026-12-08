#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
TARGETS_DIR="${ROOT_DIR}/targets"
TV2_DIR="${ROOT_DIR}/tv2"
BUILD_DIR="${TV2_DIR}/build"
HARNESS_DIR="${TV2_DIR}/harness"
HFUZZ_DIR="${HFUZZ_DIR:-/opt/honggfuzz}"

mkdir -p "$TARGETS_DIR" "$BUILD_DIR"

# Download sources if missing
cd "$TARGETS_DIR"
for ver in 1.5.90 2.1.5.1; do
    if [ ! -d "libjpeg-turbo-$ver" ]; then
        wget -q "https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/$ver.tar.gz" -O "$ver.tar.gz"
        tar -xzf "$ver.tar.gz"
    fi
done

build_version() {
    local VER="$1" TAG="$2"
    local SRC="$TARGETS_DIR/libjpeg-turbo-$VER"
    local OUT="$BUILD_DIR/$TAG"

    mkdir -p "$OUT"

    echo "[*] Building $VER ($TAG)"

    # Reproducer / ASan + UBSan
    local A="$OUT/lib_asan"
    mkdir -p "$A"
    (
        cd "$A"
        CC=clang CXX=clang++ \
        CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
        CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
        cmake "$SRC" -DENABLE_SHARED=0 -DWITH_SIMD=0 -DWITH_TURBOJPEG=1
        make -j"$(nproc)" turbojpeg-static jpeg-static
    )

    local INC="-I$SRC -I$A"
    local SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1"

    clang $SAN $INC "$HARNESS_DIR/repro_tjloadimage.c" \
        "$A/libturbojpeg.a" -lm -o "$OUT/repro_tjloadimage"
    clang $SAN $INC -DSTANDALONE_REPLAY "$HARNESS_DIR/persistent_decompress_harness.c" \
        "$A/libturbojpeg.a" -lm -o "$OUT/repro_tjdecompress2"
    clang $SAN $INC "$HARNESS_DIR/repro_skip_scanlines.c" \
        "$A/libjpeg.a" -lm -o "$OUT/repro_skip_scanlines"

    # AFL++
    local F="$OUT/lib_afl"
    mkdir -p "$F"
    (
        cd "$F"
        AFL_USE_ASAN=1 AFL_USE_UBSAN=1 CC=afl-clang-lto CXX=afl-clang-lto++ \
        cmake "$SRC" -DENABLE_SHARED=0 -DWITH_SIMD=0 -DWITH_TURBOJPEG=1
        make -j"$(nproc)" turbojpeg-static jpeg-static
    )

    local FINC="-I$SRC -I$F"
    AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-lto -g -O1 $FINC \
        "$HARNESS_DIR/persistent_harness.c" "$F/libturbojpeg.a" -lm -o "$OUT/afl_tjloadimage"
    AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-lto -g -O1 $FINC \
        "$HARNESS_DIR/persistent_decompress_harness.c" "$F/libturbojpeg.a" -lm -o "$OUT/afl_tjdecompress2"
    AFL_USE_ASAN=1 AFL_USE_UBSAN=1 afl-clang-lto -g -O1 $FINC \
        "$HARNESS_DIR/persistent_skip_scanlines_harness.c" "$F/libjpeg.a" -lm -o "$OUT/afl_skip_scanlines"

    # Honggfuzz
    command -v hfuzz-clang >/dev/null
    local H="$OUT/lib_hfuzz"
    mkdir -p "$H"
    (
        cd "$H"
        CC=hfuzz-clang CXX=hfuzz-clang++ \
        CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
        CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
        cmake "$SRC" -DENABLE_SHARED=0 -DWITH_SIMD=0 -DWITH_TURBOJPEG=1
        make -j"$(nproc)" turbojpeg-static jpeg-static
    )

    local HINC="-I$SRC -I$H -I$HFUZZ_DIR/libhfuzz -I$HFUZZ_DIR/includes"
    local HFLAGS="-DUSE_HONGGFUZZ -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1"
    hfuzz-clang $HFLAGS $HINC "$HARNESS_DIR/persistent_harness.c" \
        "$H/libturbojpeg.a" -lm -o "$OUT/hfuzz_tjloadimage"
    hfuzz-clang $HFLAGS $HINC "$HARNESS_DIR/persistent_decompress_harness.c" \
        "$H/libturbojpeg.a" -lm -o "$OUT/hfuzz_tjdecompress2"
    hfuzz-clang $HFLAGS $HINC "$HARNESS_DIR/persistent_skip_scanlines_harness.c" \
        "$H/libjpeg.a" -lm -o "$OUT/hfuzz_skip_scanlines"

    # LLVM coverage (-O0)
    local C="$OUT/lib_cov"
    mkdir -p "$C"
    (
        cd "$C"
        CC=clang CXX=clang++ \
        CFLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g" \
        CXXFLAGS="-fprofile-instr-generate -fcoverage-mapping -O0 -g" \
        cmake "$SRC" -DENABLE_SHARED=0 -DWITH_SIMD=0 -DWITH_TURBOJPEG=1
        make -j"$(nproc)" turbojpeg-static jpeg-static
    )

    local CINC="-I$SRC -I$C"
    local CFLAGS="-DSTANDALONE_REPLAY -fprofile-instr-generate -fcoverage-mapping -O0 -g"
    clang $CFLAGS $CINC "$HARNESS_DIR/persistent_harness.c" \
        "$C/libturbojpeg.a" -lm -o "$OUT/cov_tjloadimage"
    clang $CFLAGS $CINC "$HARNESS_DIR/persistent_decompress_harness.c" \
        "$C/libturbojpeg.a" -lm -o "$OUT/cov_tjdecompress2"
    clang $CFLAGS $CINC "$HARNESS_DIR/persistent_skip_scanlines_harness.c" \
        "$C/libjpeg.a" -lm -o "$OUT/cov_skip_scanlines"

    echo "[+] $TAG binaries:"
    ls -lh "$OUT"/*
}

build_version 1.5.90 v1590
build_version 2.1.5.1 v2151

echo "[+] All TV2 builds completed."
