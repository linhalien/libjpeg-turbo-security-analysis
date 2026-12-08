#!/usr/bin/env bash
# Generate clean <1KB benign seeds per CLI target + deterministic PoCs / near-PoCs.
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-/workspace}"
CJPEG_DIR="${ROOT_DIR}/seeds/cjpeg"
TGA_DIR="${ROOT_DIR}/seeds/cjpeg_targa"
JPEG_DIR="${ROOT_DIR}/seeds/jpeg"

mkdir -p "${CJPEG_DIR}" "${TGA_DIR}" "${JPEG_DIR}"

echo "[*] Generating benign cjpeg seeds (< 1KB each)..."
convert -size 16x16 xc:red -colors 256 -type Palette "BMP3:${CJPEG_DIR}/seed_8bit_palette.bmp"
convert -size 8x8 gradient:red-green -depth 8 -type TrueColor "BMP3:${CJPEG_DIR}/seed_24bit.bmp"
convert -size 16x16 gradient:blue-yellow -depth 8 "PPM:${CJPEG_DIR}/seed_ppm_8bit.ppm"
convert -size 10x10 gradient:red-green -depth 16 "PPM:${CJPEG_DIR}/seed_ppm_16bit.ppm"
convert -size 16x16 gradient:black-white -depth 8 "PGM:${CJPEG_DIR}/seed_pgm_8bit.pgm"
convert -size 16x16 gradient:black-white -depth 16 "PGM:${CJPEG_DIR}/seed_pgm_16bit.pgm"

echo "[*] Generating benign Targa seeds (< 1KB each)..."
convert -size 8x8 xc:blue "TGA:${TGA_DIR}/seed_uncompressed.tga"
convert -size 8x8 gradient:red-blue -compress RLE "TGA:${TGA_DIR}/seed_rle.tga"

echo "[*] Generating benign JPEG seeds (< 1KB each) for djpeg and jpegtran..."
convert -size 16x16 gradient:red-blue -sampling-factor 4:2:0 -quality 50 "JPG:${JPEG_DIR}/seed_420.jpg"
convert -size 16x16 gradient:green-yellow -sampling-factor 4:2:2 -quality 50 "JPG:${JPEG_DIR}/seed_422.jpg"
convert -size 16x16 gradient:black-white -interlace Plane -quality 50 "JPG:${JPEG_DIR}/seed_prog.jpg"

echo "[*] Generating low-maxval PPM, minimal CLI PoCs, and non-crashing near-PoCs..."
python3 "${ROOT_DIR}/scripts/generate_cli_pocs.py" --root "${ROOT_DIR}"

echo "[*] Checking all seed sizes:"
for dir in "${CJPEG_DIR}" "${TGA_DIR}" "${JPEG_DIR}" "${ROOT_DIR}/seeds/near_poc" "${ROOT_DIR}/seeds/poc_targeted"; do
    echo "  Directory: ${dir}"
    for f in "${dir}"/*; do
        [ -f "$f" ] || continue
        sz=$(wc -c < "$f")
        echo "    $(basename "$f"): ${sz} bytes"
    done
done
