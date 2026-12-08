# TV2 – AFL Crash Analysis: tjLoadImage

## 1. Overview

AFL++ discovered 4 unique crash inputs while fuzzing the TurboJPEG API `tjLoadImage()`.

All 4 inputs were replayed using ASan/UBSan-enabled binaries on libjpeg-turbo v1.5.90 and v2.1.5.1, with pixel formats Gray, RGB, and RGBA.

The analysis identified:
- 3 crashes matching CVE-2018-20330.
- 1 separate new integer-overflow finding in BMP row-width calculation.

## 2. Crash Analysis

| Crash ID | Result | Root cause |
|---|---|---|
| id:000001 | CVE-2018-20330 | Signed integer overflow in `pitch * height` at `turbojpeg.c:2002`. |
| id:000002 | CVE-2018-20330 | Signed integer overflow in `pitch * height` at `turbojpeg.c:2002`. |
| id:000003 | CVE-2018-20330 | Signed integer overflow in `pitch * height` at `turbojpeg.c:2002`. |
| id:000000 | New finding | Signed integer overflow in `biWidth * 4` at `rdbmp.c:590` during BMP row-width calculation. |

### 2.1 CVE-2018-20330 – Three Matching Crashes

Crash inputs:
- `id:000001`
- `id:000002`
- `id:000003`

All three inputs trigger signed integer overflow during destination-buffer size calculation in `tjLoadImage()`.

Affected expression:

`pitch * (*height)`

Source location:

`turbojpeg.c:2002`

The overflow occurs when calculating the memory allocation size for the decoded image. This matches the integer-overflow vulnerability class described by CVE-2018-20330.

### 2.2 New Finding – BMP Row-Width Integer Overflow

Crash input:
- `id:000000`

Sanitizer reports signed integer overflow at:

`rdbmp.c:590`

Affected expression:

`biWidth * 4`

The multiplication overflows the signed integer range before the result is cast to `JDIMENSION`.

This occurs while calculating the BMP row width. It is a separate issue from the destination-buffer size overflow associated with CVE-2018-20330.

This finding is recorded as a new issue requiring separate validation and impact assessment.

## 3. CVE Cross-Reference

The TV2 test scope contains five CVEs:

| CVE | Vulnerability | Target API / path | Result in this crash set |
|---|---|---|---|
| CVE-2018-1152 | Division-by-zero when processing a crafted BMP | `tjLoadImage()` | Not observed. No division-by-zero detected. |
| CVE-2018-20330 | Integer overflow in destination-buffer size calculation | `tjLoadImage()` | **Matched: 3 crashes.** |
| CVE-2021-46822 | Heap-based buffer overflow when loading a crafted PPM | `tjLoadImage(TJPF_GRAY)` | Not observed in these BMP crashes. |
| CVE-2020-35538 | NULL pointer dereference in scanline-skipping logic | `jpeg_skip_scanlines()` | Not applicable to this `tjLoadImage()` crash set. |
| CVE-2020-13790 | Heap-based buffer over-read in `get_rgb_row()` when processing a crafted PPM | `tjLoadImage(TJPF_RGB)` | Not observed in these BMP crashes. |

"Not observed" means the corresponding vulnerability was not identified in these four crash inputs. It does not mean that the CVE was disproved or that its dedicated test path passed.

## 4. Replay Results

- Total AFL crash inputs: 4.
- Replay configurations: 2 library versions × 3 pixel formats.
- Total replay executions: 24.
- v1.5.90: sanitizer findings were detected.
- v2.1.5.1: no sanitizer findings were detected in the replayed inputs.

The findings above are based on the recorded ASan/UBSan replay logs.

## 5. Artifacts

- `crash_replay.csv`: replay status and sanitizer signatures.
- `logs/`: individual replay logs for each crash, version, and pixel format.
- `crash_groups.csv`: grouped crash results.
- `crash_groups.md`: human-readable crash grouping.
- `REPORT.md`: this report.
- `summary.md`: concise result summary.

## 6. Conclusion

The `tjLoadImage()` AFL campaign produced four crash inputs:

1. Three crashes (`id:000001`, `id:000002`, `id:000003`) match the integer-overflow vulnerability class of CVE-2018-20330.
2. One crash (`id:000000`) reveals a separate signed integer overflow in BMP row-width calculation at `rdbmp.c:590`.

No evidence of CVE-2018-1152, CVE-2021-46822, or CVE-2020-13790 was found in this BMP crash set. CVE-2020-35538 belongs to the separate scanline-skipping test path.

The new BMP row-width finding should be tracked separately from the five existing CVEs.
