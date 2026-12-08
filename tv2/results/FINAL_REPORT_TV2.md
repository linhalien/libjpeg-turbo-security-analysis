# TV2 – Consolidated API Fuzzing Report

## 1. Overview

- **Target**: `libjpeg-turbo`
- **Tested versions**: `v1.5.90` (vulnerable) and `v2.1.5.1` (patched)
- **Fuzzers**: AFL++ (persistent mode, LTO + ASan + UBSan) and Honggfuzz (persistent mode, ASan + UBSan)
- **APIs fuzzed**:
  - `tjLoadImage()` (4h AFL++ + 4h Honggfuzz)
  - `jpeg_skip_scanlines()` (4h AFL++ + 4h Honggfuzz)
  - `tjDecompress2()` (6h AFL++ + 6h Honggfuzz)
- **Coverage measurement**: Hourly full-corpus `-O0` `llvm-cov` snapshots recorded in `tv2/results/coverage/api_coverage.csv`

All analyzed crash inputs were replayed against `v1.5.90` and `v2.1.5.1`. Findings reproduced on `v1.5.90` produced zero sanitizer errors on `v2.1.5.1`.

## 2. Fuzzing & Coverage Summary

| Target API | Fuzzer | Duration | Final Line Cov | Final Region Cov | Final Branch Cov | Final Execs/s | Findings / Triage |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `tjLoadImage()` | AFL++ | 4h | 6.42% | 4.64% | 4.76% | 2,373.75 | 4 unique crashes: **CVE-2018-20330** (3), **New finding `rdbmp.c:590`** (1) |
| `tjLoadImage()` | Honggfuzz | 4h | 6.08% | 4.43% | 4.47% | N/A (`0`) | 7,100 crash files (12 deduplicated groups): **CVE-2018-14498**, **CVE-2021-46822** |
| `jpeg_skip_scanlines()` | AFL++ | 4h | 41.87% | 45.68% | 54.70% | 1,339.60 | 93 crashes replayed (93/93 on v1.5.90, 0 on v2.1.5.1): **CVE-2020-35538** |
| `jpeg_skip_scanlines()` | Honggfuzz | 4h | 18.84% | 20.01% | 22.04% | N/A (`0`) | 4,312 crash files (1 deduplicated group): **CVE-2020-35538** |
| `tjDecompress2()` | AFL++ | 6h | 22.72% | 19.59% | 19.77% | 2,372.33 | 2,416 corpus files (51,668,988 execs, 38.57% bitmap): 0 crashes, 0 hangs |
| `tjDecompress2()` | Honggfuzz | 6h | 22.65% | 19.41% | 19.85% | N/A (`0`) | 53,633 corpus files; 100 `SIGVTALRM` timeouts → 0 real crashes, 0 hangs >3s standalone |

## 3. Detailed Target Results

### 3.1 `tjLoadImage()`

- **AFL++ (4h)**:
  - 4 unique crash inputs; 24 replay executions (2 versions × 3 pixel formats: `gray`, `rgb`, `rgba`).
  - 3 inputs (`id:000001`, `id:000002`, `id:000003`) matched **CVE-2018-20330**: signed integer overflow in `pitch * (*height)` at `turbojpeg.c:2002`.
  - 1 input (`id:000000`) revealed a **new signed integer overflow** in `biWidth * 4` at `rdbmp.c:590` during BMP row-width calculation.
  - `v2.1.5.1`: 0 sanitizer errors across all 12 replays.
- **Honggfuzz (4h)**:
  - 7,100 crash files; 21,300 replay executions across `gray`, `rgb`, `rgba`; deduplicated into 12 groups in `regrouped.csv`.
  - Matched **CVE-2018-14498**: BMP heap-buffer over-read in `get_8bit_row()` at `rdbmp.c:181–211`.
  - Matched **CVE-2021-46822**: PPM heap-buffer overflow in `get_word_rgb_row()` at `rdppm.c:540–550`.

### 3.2 `jpeg_skip_scanlines()`

- **AFL++ (4h)**:
  - 93 crash inputs replayed on each version.
  - `v1.5.90`: 93/93 sanitizer errors (single root cause).
  - `v2.1.5.1`: 0 sanitizer errors (77 clean completions, 16 rejected malformed JPEG inputs).
  - Matched **CVE-2020-35538**: NULL pointer dereference of `cinfo->cconvert` (`struct jpeg_color_deconverter`) in `read_and_discard_scanlines()` at `jdapistd.c:325:36` (upstream fix: `9120a247436e84c0b4eea828cb11e8f665fcde30`).
- **Honggfuzz (4h)**:
  - 4,312 crash files deduplicated into 1 group (`group_002.log`).
  - Confirmed identical root cause to AFL++ (**CVE-2020-35538** at `jdapistd.c:325:36`), deduplicated rather than double-counted as a new bug.

### 3.3 `tjDecompress2()`

- **AFL++ (6h)**: 2,416 corpus files, 51,668,988 total executions (2,372.33 execs/s at hour 6, 38.57% bitmap coverage), 22.72% line / 19.77% branch coverage, 0 crashes, 0 hangs.
- **Honggfuzz (6h)**: 53,633 corpus files, 22.65% line / 19.85% branch coverage, 100 `SIGVTALRM` timeout files (>2s under ASan+UBSan).
- **Timeout triage**: Replaying all 100 Honggfuzz `SIGVTALRM` files standalone against `cov_tjdecompress2_v1590` (without ASan+UBSan, 3s limit per file) yielded `total=100`, `non_sigvtalrm=0`, `hangs_gt_3s=0`, `signal_crashes=0` — confirming all 100 entries are ASan+UBSan instrumentation slowdown timeouts rather than real memory-safety bugs or DoS hangs. See `tv2/results/tjdecompress2_cuong_summary.md` for full hourly tables.

## 4. Consolidated Findings

### Known CVEs matched by fuzzing (4)

1. **CVE-2018-20330** – Signed integer overflow in destination-buffer size calculation (`turbojpeg.c:2002`, AFL++ on `tjLoadImage`).
2. **CVE-2020-35538** – NULL pointer dereference of `cinfo->cconvert` during scanline skipping (`jdapistd.c:325:36`, AFL++ & Honggfuzz on `jpeg_skip_scanlines`).
3. **CVE-2018-14498** – BMP heap-buffer over-read in `get_8bit_row()` (`rdbmp.c:181–211`, Honggfuzz on `tjLoadImage`, bonus finding outside original API-only target list).
4. **CVE-2021-46822** – 16-bit PPM heap-buffer overflow in `get_word_rgb_row()` (`rdppm.c:540–550`, Honggfuzz on `tjLoadImage`).

### New findings not matched to existing CVEs (1)

1. **BMP row-width signed integer overflow** (`biWidth * 4` at `rdbmp.c:590`, AFL++ on `tjLoadImage`, crash `id:000000`).

## 5. CVE Test Scope & Baseline PoC Verification (`verify_api_cves.sh`)

All 4 targeted TV2 API CVEs were deterministically verified against `v1.5.90` and `v2.1.5.1` using `./tv2/scripts/verify_api_cves.sh` (logs saved in `tv2/results/poc_verify_logs/`):

| CVE | Target API | Fuzzing Result | Baseline PoC (`v1.5.90`) | Baseline PoC (`v2.1.5.1`) |
| --- | --- | --- | --- | --- |
| CVE-2018-1152 | `tjLoadImage()` | Not observed in 4h fuzzing | **SANITIZER_REPORTED** (`rdbmp.c:579:38`, UBSan signed int overflow `1073741824 * 3`) | **Clean** (`NONZERO_EXIT`, rejected `Insufficient memory (case 7)`) |
| CVE-2018-20330 | `tjLoadImage()` | **Matched** (AFL++) | **SANITIZER_REPORTED** (`turbojpeg.c:2002:47`, UBSan signed int overflow `262144 * 16385`) | **Clean** (`NONZERO_EXIT`, rejected `Premature end of input file`) |
| CVE-2021-46822 | `tjLoadImage()` | **Matched** (Honggfuzz) | **SANITIZER_REPORTED** (`rdppm.c:550:12`, ASan `heap-buffer-overflow` in `get_word_rgb_row`) | **Clean** (`NONZERO_EXIT`, rejected `Bogus input colorspace`) |
| CVE-2020-35538 | `jpeg_skip_scanlines()` | **Matched** (AFL++ & Honggfuzz) | **SANITIZER_REPORTED** (`jdapistd.c:325:36`, UBSan NULL deref + ASan SEGV in `read_and_discard_scanlines`) | **Clean** (`CLEAN_EXIT`, exit code `0`) |
| CVE-2018-14498 | `tjLoadImage()` (BMP) | **Additionally matched** (Honggfuzz) | — *(bonus BMP CVE outside 4-CVE baseline script)* | — |

## 6. Reproducibility & Evidence

### Reproducing the Environment & Verification
```bash
# 1. Build base and TV2 Docker images (includes AFL++, Honggfuzz, LLVM coverage tools)
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker build -t libjpeg-tv2-env -f docker/Dockerfile.tv2 .

# 2. Build v1.5.90 & v2.1.5.1 reproducers, fuzzers, and -O0 llvm-cov binaries
docker run --rm -v "${PWD}:/workspace" libjpeg-tv2-env ./tv2/scripts/build_tv2.sh

# 3. Verify all 4 targeted API CVEs (v1.5.90 vs v2.1.5.1)
docker run --rm -v "${PWD}:/workspace" libjpeg-tv2-env ./tv2/scripts/verify_api_cves.sh

# 4. Run fuzzing + hourly coverage campaign for any target
docker run --rm -v "${PWD}:/workspace" libjpeg-tv2-env \
  ./tv2/scripts/run_campaign_and_cov.sh <afl|hfuzz> <tjloadimage|tjdecompress2|skip_scanlines> <hours>
```

### Committed Artifacts
- Baseline PoC verification logs (4/4 API CVEs, `v1.5.90` vs `v2.1.5.1`): `tv2/results/poc_verify_logs/`
- Unified hourly coverage CSV (all 3 API targets): `tv2/results/coverage/api_coverage.csv`
- `tjDecompress2` 6h breakdown & timeout triage: `tv2/results/tjdecompress2_cuong_summary.md` (`tv2/results/coverage/api_coverage_tjdecompress2.csv`)
- AFL++ crash analysis & logs:
  - `tv2/results/phase7_crash_analysis/afl/tjloadimage/` (`REPORT.md`, `crash_replay.csv`, `logs/`)
  - `tv2/results/phase7_crash_analysis/afl/skip_scanlines/` (`REPORT.md`, `crash_groups.csv`, `crash_replay.csv`, Windows-safe representative `logs/`)
- Honggfuzz deduplicated crash analysis & representative PoCs:
  - `tv2/results/phase7_crash_analysis/hfuzz_v1590/REPORT.md`
  - `tv2/results/phase7_crash_analysis/hfuzz_v1590/all_replays/regrouped.csv`
  - `tv2/results/phase7_crash_analysis/hfuzz_v1590/all_replays/group_logs/` (13 representative logs, 1 per deduplicated group)
  - `tv2/results/phase7_crash_analysis/hfuzz_v1590/representative_inputs/` (`MANIFEST.csv` + 13 representative `.fuzz` inputs)
