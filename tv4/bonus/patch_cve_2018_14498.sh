#!/usr/bin/env bash
# Bonus Patch Verification (TV4):
# Applies a bounds-check patch for CVE-2018-14498 (rdbmp.c get_8bit_row) on
# libjpeg-turbo v1.5.90, saves tv4/results/patch_cve_2018_14498.diff, builds
# cjpeg_v1590_patched_asan, and compares before vs after on poc_cve_2018_14498.bmp.
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
TARGETS_DIR="${ROOT_DIR}/targets"
TV4_DIR="${ROOT_DIR}/tv4"
RES_DIR="${TV4_DIR}/results"
BUILD_DIR="${TV4_DIR}/build"
SRC_ORIG="${TARGETS_DIR}/libjpeg-turbo-1.5.90"
SRC_PATCHED="${TARGETS_DIR}/libjpeg-turbo-1.5.90-patched"
DIFF_FILE="${RES_DIR}/patch_cve_2018_14498.diff"

mkdir -p "${TARGETS_DIR}" "${RES_DIR}" "${BUILD_DIR}"

if [ ! -d "${SRC_ORIG}" ]; then
    echo "[*] Cloning libjpeg-turbo 1.5.90..."
    git clone --depth 1 --branch 1.5.90 https://github.com/libjpeg-turbo/libjpeg-turbo.git "${SRC_ORIG}"
fi

rm -rf "${SRC_PATCHED}"
cp -r "${SRC_ORIG}" "${SRC_PATCHED}"

echo "[*] Applying CVE-2018-14498 bounds-check patch to rdbmp.c..."
python3 - "${SRC_PATCHED}/rdbmp.c" "${SRC_ORIG}/rdbmp.c" "${DIFF_FILE}" <<'EOF'
import difflib, sys
from pathlib import Path

patched_p, orig_p, diff_p = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
orig = orig_p.read_text(encoding="utf-8")
text = orig

replacements = [
    (
        "  int bits_per_pixel;           /* remembers 8- or 24-bit format */",
        "  int bits_per_pixel;           /* remembers 8- or 24-bit format */\n"
        "  int cmap_length;              /* TV4 patch: colormap length */",
    ),
    (
        "  register JSAMPARRAY colormap = source->colormap;\n"
        "  JSAMPARRAY image_ptr;\n"
        "  register int t;",
        "  register JSAMPARRAY colormap = source->colormap;\n"
        "  int cmaplen = source->cmap_length;\n"
        "  JSAMPARRAY image_ptr;\n"
        "  register int t;",
    ),
    (
        "      t = GETJSAMPLE(*inptr++);\n      *outptr++ = colormap[0][t];",
        "      t = GETJSAMPLE(*inptr++);\n      if (t >= cmaplen) ERREXIT(cinfo, JERR_BMP_BADCMAP);\n      *outptr++ = colormap[0][t];",
    ),
    (
        "      t = GETJSAMPLE(*inptr++);\n      rgb_to_cmyk(colormap[0][t],",
        "      t = GETJSAMPLE(*inptr++);\n      if (t >= cmaplen) ERREXIT(cinfo, JERR_BMP_BADCMAP);\n      rgb_to_cmyk(colormap[0][t],",
    ),
    (
        "        t = GETJSAMPLE(*inptr++);\n        outptr[rindex] = colormap[0][t];",
        "        t = GETJSAMPLE(*inptr++);\n        if (t >= cmaplen) ERREXIT(cinfo, JERR_BMP_BADCMAP);\n        outptr[rindex] = colormap[0][t];",
    ),
    (
        "    /* Allocate space to store the colormap */",
        "    source->cmap_length = (int)biClrUsed;\n    /* Allocate space to store the colormap */",
    ),
]

for old, new in replacements:
    assert old in text, f"Missing anchor: {old}"
    text = text.replace(old, new)

patched_p.write_text(text, encoding="utf-8")
diff = "".join(difflib.unified_diff(
    orig.splitlines(keepends=True),
    text.splitlines(keepends=True),
    fromfile="a/rdbmp.c",
    tofile="b/rdbmp.c",
))
diff_p.write_text(diff, encoding="utf-8")
print(f"[+] Saved patch diff to {diff_p}")
EOF

build_asan_cjpeg() {
    local src="$1"
    local bdir="$2"
    local out_bin="$3"
    mkdir -p "${bdir}" && cd "${bdir}"
    CC=clang CXX=clang++ \
    CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
    CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
    cmake "${src}" -DENABLE_SHARED=0 -DWITH_SIMD=0 >/dev/null
    make -j"$(nproc)" cjpeg-static >/dev/null
    cp "${bdir}/cjpeg-static" "${out_bin}"
}

echo "[*] Building unpatched and patched cjpeg with ASan..."
build_asan_cjpeg "${SRC_ORIG}"    "${BUILD_DIR}/v1590_orig"    "${BUILD_DIR}/cjpeg_v1590_orig_asan"
build_asan_cjpeg "${SRC_PATCHED}" "${BUILD_DIR}/v1590_patched" "${BUILD_DIR}/cjpeg_v1590_patched_asan"

POC="${ROOT_DIR}/seeds/poc_targeted/poc_cve_2018_14498.bmp"
if [ ! -f "${POC}" ]; then
    echo "[*] Creating temporary poc_cve_2018_14498.bmp for verification..."
    POC="/tmp/poc_cve_2018_14498.bmp"
    python3 -c '
import struct
from pathlib import Path
fh = struct.pack("<2sIHHI", b"BM", 66, 0, 0, 62)
ih = struct.pack("<IiiHHIIiiII", 40, 4, 1, 1, 8, 0, 4, 0, 0, 2, 0)
cmap = b"\x00\x00\x00\x00\xff\xff\xff\x00"
Path("/tmp/poc_cve_2018_14498.bmp").write_bytes(fh + ih + cmap + b"\xff\xff\xff\xff")
'
fi

LOG="${RES_DIR}/patch_verify_cve_2018_14498.log"
set +e
echo "=== UNPATCHED v1.5.90 ===" > "${LOG}"
"${BUILD_DIR}/cjpeg_v1590_orig_asan" -outfile /dev/null "${POC}" >> "${LOG}" 2>&1
rc_orig=$?
echo -e "\n=== PATCHED v1.5.90 (TV4) ===" >> "${LOG}"
"${BUILD_DIR}/cjpeg_v1590_patched_asan" -outfile /dev/null "${POC}" >> "${LOG}" 2>&1
rc_patch=$?
set -e

echo "[+] Unpatched exit=${rc_orig} (expect ASan crash) | Patched exit=${rc_patch} (expect clean exit, no ASan)"
echo "[+] Verification log saved to ${LOG}"
