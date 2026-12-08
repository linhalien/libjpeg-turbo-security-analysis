# tjLoadImage – AFL Crash Summary

## Results

- **3 crashes match CVE-2018-20330:** `id:000001`, `id:000002`, `id:000003`.
  - Signed integer overflow in `pitch * height`.
  - Source: `turbojpeg.c:2002`.
  - Impact area: destination image-buffer size calculation.

- **1 new finding:** `id:000000`.
  - Signed integer overflow in `biWidth * 4`.
  - Source: `rdbmp.c:590`.
  - Impact area: BMP row-width calculation.

## CVE Cross-Reference

| CVE | Result in this crash set |
|---|---|
| CVE-2018-1152 | Not observed |
| CVE-2018-20330 | **3 matching crashes** |
| CVE-2021-46822 | Not observed |
| CVE-2020-35538 | Separate scanline-skipping target |
| CVE-2020-13790 | Not observed |

## Replay

- 4 crash inputs.
- 24 replay executions across 2 versions and 3 pixel formats.
- Sanitizer findings on v1.5.90.
- No sanitizer findings on v2.1.5.1.

Evidence: `crash_replay.csv` and `logs/`.
