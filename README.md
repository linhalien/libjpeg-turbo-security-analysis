# Static and Dynamic Security Analysis of `libjpeg-turbo`

**IT4508E — Software Security Final Project**  
Comparative empirical study across **Dynamic Fuzzing** (CLI & API), **Rule-based Static Analysis**, and **Bounded Model Checking** on `libjpeg-turbo`.

---

## 1. Target Versions & 9 CVEs (6 Bug Classes)

| Role | Version | Purpose |
|---|---|---|
| **Vulnerable Baseline** | `libjpeg-turbo v1.5.90` (2.0 beta1) | Contains all 9 target CVEs; supports CMake + TurboJPEG `tjLoadImage()` |
| **Patched Baseline** | `libjpeg-turbo v2.1.5.1` | Patches all 9 target CVEs; used for cross-version verification & diffing |

| # | CVE | Bug Class (CWE) | File / Function | Owner |
|---:|---|---|---|---|
| 1 | `CVE-2018-1152` | Divide-by-Zero (`CWE-369`) | `rdbmp.c` (`start_input_bmp`) | TV2 (API), TV3, TV4 |
| 2 | `CVE-2018-20330` | Integer Overflow (`CWE-190`) | `turbojpeg.c` (`tjLoadImage`) | TV2 (API), TV3, TV4 |
| 3 | `CVE-2020-17541` | Stack Buffer Overflow (`CWE-121`) | `jchuff.c` (`encode_one_block`) | TV1 (CLI `jpegtran`), TV3 |
| 4 | `CVE-2020-35538` | NULL Pointer Dereference (`CWE-476`) | `jdapistd.c` (`jpeg_skip_scanlines`) | TV2 (API), TV3 |
| 5 | `CVE-2018-11813` | Infinite EOF Loop / DoS (`CWE-835`) | `rdtarga.c` (`read_non_rle_pixel`) | TV1 (CLI `cjpeg -targa`), TV3 |
| 6 | `CVE-2018-14498` | Heap Buffer Over-read (`CWE-125`) | `rdbmp.c` (`get_8bit_row`) | TV1 (CLI `cjpeg`), TV3, TV4 |
| 7 | `CVE-2018-19664` | Heap Buffer Over-read (`CWE-125`) | `wrbmp.c` (`put_pixel_rows`) | TV1 (CLI `djpeg`), TV3 |
| 8 | `CVE-2020-13790` | Heap Buffer Over-read (`CWE-125`) | `rdppm.c` (`get_rgb_row`) | TV1 (CLI `cjpeg`), TV2, TV3, TV4 |
| 9 | `CVE-2021-46822` | Heap Buffer Overflow WRITE (`CWE-787`) | `rdppm.c` (`get_word_rgb_row`) | TV2 (API `tjLoadImage`), TV3, TV4 |

---

## 2. Team Roles, Branches & Guides

| Member | Role | Branch | Tools | Guide & Report |
|---|---|---|---|---|
| **Hải (TV1)** | CLI Fuzzing & Baseline | `cli-fuzzing` | AFL++ (LTO + ASan + UBSan + CMPLOG), `llvm-cov` (`-O0`) | [TV1_README.md](TV1_README.md) · [TV1_TODO.md](TV1_TODO.md) |
| **Linh (TV2)** | API Fuzzing & Fuzzer Comparison | `api-fuzzing` | AFL++ vs HonggFuzz (Persistent Mode), `llvm-cov` (`-O0`) | [tv2/README.md](tv2/README.md) · [tv2/results/FINAL_REPORT_TV2.md](tv2/results/FINAL_REPORT_TV2.md) |
| **Cường (TV3)** | Full-Repo Static Analysis | `static-analysis` | Cppcheck, Clang `scan-build`, Meta Infer, GCC `-fanalyzer`, Semgrep, CodeQL | [static/STATIC_REPORT.md](static/STATIC_REPORT.md) |
| **Huy (TV4)** | Bounded Model Checking & Bonus | `model-checking` | ESBMC, CBMC (`--unwind 8`), Bug Injection & CVE Patching | [tv4/README.md](tv4/README.md) · [tv4/TV4_TODO.md](tv4/TV4_TODO.md) |

---

## 3. Quick Start per Role (Docker)

### TV1 — CLI Fuzzing (`cli-fuzzing`)
```bash
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker run -it --rm -v "$(pwd):/workspace" libjpeg-fuzz-env bash
# Inside container:
./scripts/build_asan.sh && ./scripts/generate_seeds.sh && ./scripts/verify_baseline.sh
./scripts/run_fuzz_and_cov.sh cjpeg near_poc 5
```

### TV2 — API Fuzzing (`api-fuzzing`)
```bash
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker build -t libjpeg-tv2-env -f docker/Dockerfile.tv2 .
docker run -it --rm -v "$(pwd):/workspace" libjpeg-tv2-env bash
# Inside container:
python3 tv2/scripts/generate_tv2_seeds_and_pocs.py && ./tv2/scripts/build_tv2.sh && ./tv2/scripts/verify_api_cves.sh
./tv2/scripts/run_campaign_and_cov.sh afl tjloadimage 4
```

### TV3 — Static Analysis (`static-analysis`)
```bash
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker build -t libjpeg-static-env -f docker/Dockerfile.static .
docker run -it --rm -v "$(pwd):/workspace" libjpeg-static-env bash
# Inside container:
./static/run_static.sh && python3 static/parse_results.py && python3 static/apply_triage.py
```

### TV4 — Model Checking & Bonus (`model-checking`)
```bash
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker build -t libjpeg-tv4-env -f docker/Dockerfile.tv4 .
docker run -it --rm -v "$(pwd):/workspace" libjpeg-tv4-env bash
# Inside container:
./tv4/scripts/run_bmc.sh
python3 tv4/bonus/inject_bugs.py
./tv4/bonus/patch_cve_2018_14498.sh
```
