# TV2 – Honggfuzz Crash Analysis (libjpeg-turbo v1.5.90)

## 1. Overview

- Target: libjpeg-turbo v1.5.90
- Fuzzing targets:
  - `tjLoadImage()`
  - `jpeg_skip_scanlines()`
  - *(Note: `tjDecompress2()` 6-hour Honggfuzz results and timeout triage are documented separately in `tv2/results/tjdecompress2_cuong_summary.md`.)*
- Fuzzer: Honggfuzz
- Duration: approximately 4 hours per target
- Total crashes collected: 11,412
  - `tjLoadImage`: 7,100
  - `skip_scanlines`: 4,312
- All collected crashes were replayed using ASan/UBSan binaries (`repro_tjloadimage` and `repro_skip_scanlines`).
- Total replay attempts: 25,612
  - `tjLoadImage`: 21,300 (3 pixel formats: `gray`, `rgb`, `rgba`)
  - `skip_scanlines`: 4,312

## 2. Main Findings

### Finding 1 – BMP Heap Buffer Over-read

- CVE: **CVE-2018-14498**
- API: `tjLoadImage()`
- Source: `rdbmp.c`, function `get_8bit_row()` (lines 181–211)
- Sanitizer: AddressSanitizer (`heap-buffer-overflow` / out-of-bounds read)
- Description: Malformed BMP input triggers an out-of-bounds memory read while processing 8-bit BMP rows.
- Assessment: Confirmed match to CVE-2018-14498.

### Finding 2 – PPM Heap Buffer Overflow

- CVE: **CVE-2021-46822**
- API: `tjLoadImage()`
- Source: `rdppm.c:540–550`, function `get_word_rgb_row()`
- Sanitizer: AddressSanitizer (`heap-buffer-overflow`)
- Description: Malformed 16-bit PPM input triggers an out-of-bounds memory access while processing RGB pixel data.
- Assessment: Confirmed match to CVE-2021-46822.

### Finding 3 – NULL Pointer Dereference in `jpeg_skip_scanlines()`

- CVE: **CVE-2020-35538** *(deduplicated with AFL++ `skip_scanlines` finding)*
- API: `jpeg_skip_scanlines()`
- Source: `jdapistd.c:325:36`, function `read_and_discard_scanlines()`
- Sanitizer: AddressSanitizer + UndefinedBehaviorSanitizer
  - UBSan: `member access within null pointer of type 'struct jpeg_color_deconverter'` (`cinfo->cconvert`)
  - ASan: `SEGV on unknown address 0x000000000008`
- Description: A malformed JPEG input with `do_fancy_upsampling=FALSE` triggers a NULL pointer dereference of `cinfo->cconvert` during scanline skipping.
- Assessment: Confirmed match to **CVE-2020-35538** (fixed upstream in `9120a247436e84c0b4eea828cb11e8f665fcde30`; does not reproduce on `v2.1.5.1`).

## 3. Replay Summary

| Target | Crash files | Replay attempts | Deduplicated groups (`regrouped.csv`) |
| --- | ---: | ---: | ---: |
| `tjLoadImage` | 7,100 | 21,300 | 12 |
| `skip_scanlines` | 4,312 | 4,312 | 1 |
| **Total** | **11,412** | **25,612** | **13** |

## 4. Conclusion

Across 11,412 Honggfuzz crash files (25,612 ASan/UBSan replays), deduplication confirmed **3 known CVEs** on `libjpeg-turbo v1.5.90`:
- **CVE-2018-14498** (`rdbmp.c`, `get_8bit_row`)
- **CVE-2021-46822** (`rdppm.c`, `get_word_rgb_row`)
- **CVE-2020-35538** (`jdapistd.c:325`, `read_and_discard_scanlines`)

## 5. Evidence

- Deduplicated summary table: `all_replays/regrouped.csv`
- Representative ASan/UBSan logs for all 13 deduplicated groups: `all_replays/group_logs/`
- Representative `.fuzz` crash inputs (1 per deduplicated group, with original path mapping): `representative_inputs/` (`MANIFEST.csv` + 13 `.fuzz` files)
- Per-target representative logs & summaries:
  - `tjloadimage/logs/representative.log`, `tjloadimage/replay_summary.tsv`
  - `skip_scanlines/logs/representative.log`, `skip_scanlines/replay_summary.tsv`
- Replay binaries (built by `tv2/scripts/build_tv2.sh`):
  - `tv2/build/v1590/repro_tjloadimage`
  - `tv2/build/v1590/repro_skip_scanlines`
