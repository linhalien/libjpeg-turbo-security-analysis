# TV2 `tjdecompress2` 6-Hour Fuzzing Summary (Cuong)

## Campaign Overview
- **Target**: `tjdecompress2` (`libjpeg-turbo v1.5.90`, persistent mode)
- **Fuzzers**: AFL++ (`afl`) and HonggFuzz (`hfuzz`)
- **Duration**: 6 hours per fuzzer (hourly coverage snapshots via `llvm-cov` / `cov_tjdecompress2_v1590`)
- **Coverage CSV**: `tv2/results/coverage/api_coverage_tjdecompress2.csv`

## Final 6-Hour Results Comparison

| Metric | AFL++ (`afl`) | HonggFuzz (`hfuzz`) |
| --- | ---: | ---: |
| Duration | 6h | 6h |
| Corpus files | 2,416 | 53,633 |
| Execs/sec (6h) | 2,372.33 | N/A (`0` in script log) |
| Total Execs | 51,668,988 | N/A |
| Bitmap Coverage | 38.57% | N/A |
| Line Coverage (6h) | 22.72% | 22.65% |
| Region Coverage (6h) | 19.59% | 19.41% |
| Branch Coverage (6h) | 19.77% | 19.85% |
| Crashes Found | 0 | 100 (`SIGVTALRM` timeouts) |
| Hangs Found | 0 | 0 |

## Hourly Progression

| Hour | Tool | Corpus (`execs/s`) | Line Cov | Region Cov | Branch Cov | Crashes (`SIGVTALRM`) |
| ---: | --- | --- | ---: | ---: | ---: | ---: |
| 1 | `hfuzz` | 4,923 (`0`) | 21.93% | 18.87% | 19.05% | 4 |
| 1 | `afl` | 1,836 (`1322.07`) | 22.09% | 19.02% | 18.98% | 0 |
| 2 | `hfuzz` | 11,981 (`0`) | 22.09% | 18.95% | 19.18% | 15 |
| 2 | `afl` | 2,145 (`1702.45`) | 22.16% | 19.06% | 19.07% | 0 |
| 3 | `hfuzz` | 25,400 (`0`) | 22.09% | 18.96% | 19.20% | 41 |
| 3 | `afl` | 2,221 (`1965.40`) | 22.16% | 19.10% | 19.14% | 0 |
| 4 | `hfuzz` | 26,624 (`0`) | 22.14% | 19.04% | 19.32% | 54 |
| 4 | `afl` | 2,258 (`2084.77`) | 22.20% | 19.16% | 19.16% | 0 |
| 5 | `hfuzz` | 42,452 (`0`) | 22.54% | 19.32% | 19.66% | 78 |
| 5 | `afl` | 2,395 (`2225.69`) | 22.72% | 19.57% | 19.75% | 0 |
| 6 | `hfuzz` | 53,633 (`0`) | 22.65% | 19.41% | 19.85% | 100 |
| 6 | `afl` | 2,416 (`2372.33`) | 22.72% | 19.59% | 19.77% | 0 |

## HonggFuzz Timeout Triage (`hfuzz_crashes/`)
All 100 files recorded in `tv2/results/campaigns/hfuzz_tjdecompress2_v1590/hfuzz_crashes/` were replayed standalone against `/workspace/tv2/build/cov_tjdecompress2_v1590` (without ASan+UBSan, 3-second timeout per input):
- Total crash/timeout files inspected: `100`
- Non-`SIGVTALRM` files: `0`
- Standalone hangs (> 3s without ASan): `0`
- Standalone signal crashes: `0`

**Conclusion**: No real memory-safety crashes or standalone >3s DoS hangs were found on `tjdecompress2` (`libjpeg-turbo v1.5.90`) across 6 hours of AFL++ and HonggFuzz fuzzing. All 100 HonggFuzz `SIGVTALRM` entries are false-positive timeouts caused by ASan+UBSan instrumentation overhead exceeding HonggFuzz's 2-second per-input timeout.
