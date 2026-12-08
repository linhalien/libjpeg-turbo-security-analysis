# TV3 — Full-Repo Static Analysis Report (`libjpeg-turbo` v1.5.90 vs v2.1.5.1)

## 1. Scope & Methodology
- **Target versions:** `libjpeg-turbo` **v1.5.90** (vulnerable baseline, 78 C files compiled) vs **v2.1.5.1** (patched baseline, 79 C files compiled).
- **Evaluation strategy (3 dimensions):**
  1. **Blind SAST ("Soi mù" — 6 tools, zero CVE-specific rules):** Cppcheck 2.13.0, Clang Static Analyzer (`scan-build`, Clang 20.1.2), Meta Infer v1.3.0 (`--bufferoverrun` + `pulse`), GCC 11.5 `-fanalyzer`, Semgrep 1.188.0 (`--config p/c`), and CodeQL v2.27.6 (`codeql/cpp-queries:codeql-suites/cpp-security-extended.qls`, 98 queries).
  2. **FP Tuning (`ERREXIT` `noreturn` modeling + Clang Taint):** Modeling `libjpeg-turbo`'s `longjmp`-based `ERREXIT*` macros as `noreturn` (`static/rules/libjpeg.cfg` + temporary `jerror.h` annotation) and enabling Clang `optin.taint.GenericTaint` / GCC `-fanalyzer-checker=taint` to measure false-positive reduction without losing true positives.
  3. **Targeted SAST ("Soi biết trước" — 4 CWE-class rules):** Comparing semantic/type-aware custom **CodeQL** queries (`static/rules/codeql_custom/`) against lightweight AST pattern **Semgrep** YAML rules (`static/rules/semgrep_custom.yml`) across both `v1.5.90` and `v2.1.5.1` to test both detection and patch verification.
- **Manual triage scope (baseline):** 100% of Cppcheck `error`-level findings repo-wide and 100% of priority findings inside the 8 CVE target files (`rdbmp.c`, `rdppm.c`, `rdtarga.c`, `wrbmp.c`, `turbojpeg.c`, `jchuff.c`, `jdapistd.c`, `jutils.c`).

---

## 2. Baseline Quantitative Summary & Execution Time (Cppcheck & `scan-build`)

| Version | Tool | Files Analyzed | Runtime (s) | Total Findings | Priority Findings | In 8 CVE Files |
|---|---|---:|---:|---:|---:|---:|
| `v1.5.90` | Cppcheck 2.13.0 | 78 | 39s | 796 (`6 error, 70 warning, 27 portability, 693 style`) | 103 | 16 |
| `v1.5.90` | Clang `scan-build` | 78 | 456s | 78 | 78 | 14 |
| `v2.1.5.1` | Cppcheck 2.13.0 | 79 | 45s | 806 (`6 error, 56 warning, 27 portability, 717 style`) | 89 | 14 |
| `v2.1.5.1` | Clang `scan-build` | 79 | 448s | 79 | 79 | 12 |

**Baseline triage breakdown across `static_findings_priority.csv` (349 rows):**
- **FP (False Positive):** 89
- **TP (Non-Security):** 57 (code quality, portability UB, or non-security leak)
- **Untriaged (Non-CVE File):** 203 (warnings/style outside the 8 CVE files)
- **Needs Review:** 0

---

## 3. Extended 6-Tool Comparison: Blind SAST vs Tuning vs Targeted SAST

| Mode | Tool / Configuration | Runtime (`v1.5.90` / `v2.1.5.1`) | Alerts (`v1.5.90` → `v2.1.5.1`) | Target CVE Recall (out of 9) | Key Outcome |
|---|---|---|---:|---|---|
| **Blind** | Cppcheck 2.13.0 | 39s / 45s | `103 → 89` *(prio)* | **0 / 9** | Fast, high `ERREXIT` (`longjmp`) FP noise |
| **Blind** | Clang `scan-build` 20 | 456s / 448s | `78 → 79` | **0 / 9** | Found real non-CVE **Memory Leak** `turbojpeg.c:640` (fixed in `v2.1.5.1`) |
| **Blind** | Meta Infer v1.3.0 (`--bufferoverrun` + `pulse`) | 153s / 161s | `117 → 131` | **0 / 9** | Independently confirmed `turbojpeg.c:639` leak (fixed in `v2.1.5.1`) & `:676,680` uninit read |
| **Blind** | GCC 11.5 `-fanalyzer` | ~97s / 97s | `5 → 5` | **0 / 9** | Low noise, but all 5 alerts (`4 null-deref, 1 malloc-leak`) are `ERREXIT` FPs |
| **Blind** | Semgrep 1.188.0 (`--config p/c`) | 5s / 5s | `0 → 0` | **0 / 9** | Public OSS `p/c` ships only 2 C rules → 0 alerts across 157 files |
| **Blind** | **CodeQL v2.27.6** (`cpp-security-extended`, 98 queries) | 845s / 563s | **`46 → 42`** | **1 / 9 (`CVE-2018-20330`)** | **Only blind SAST tool to catch a target CVE** (`turbojpeg.c:2002`) — alert **vanishes cleanly on `v2.1.5.1`** |
| **Tuning** | Cppcheck + `scan-build` + GCC (`ERREXIT noreturn` + taint) | ~73s / ~75s *(Cppcheck/GCC)* | Cppcheck prio: **`103 → 51` (-50.5%)**, **`89 → 33` (-62.9%)**<br>`scan-build`: **`78 → 38` (-51.3%)**, **`79 → 38` (-51.9%)**<br>GCC: **`5 → 0` (-100%)** | **0 / 9** | Eliminated >50%–100% of `ERREXIT` FPs while retaining 100% of real TPs (`turbojpeg.c:640`); Clang `optin.taint.GenericTaint` added 5 taint alerts |
| **Targeted** | Semgrep Custom YAML (4 rules) | 13s / 17s | `93 → 87` | **1 / 9** *(patch-verified)* | Fast; catches `CVE-2018-20330` (`turbojpeg.c:2002`, gone in `v2.1.5.1`), but lacks C type/macro info → FPs on `rdbmp.c:586,599` in `v2.1.5.1` and misses `rdtarga.c` / `jdapistd.c` |
| **Targeted** | **CodeQL Custom `.ql`** (4 rules, AST-refined) | 351s / 282s | **`69 → 37`** | **5 / 9 + 1 New Finding** *(patch-verified)* | Catches & verifies patch removal for **`CVE-2018-1152`**, **`CVE-2018-20330`**, **`CVE-2018-11813`**, **`CVE-2018-14498`**, **`CVE-2020-35538`** (main deref sites), and TV2 AFL++ new finding **`rdbmp.c:590`** |

---

## 4. Ground-Truth Recall Against the 9 Target CVEs (`v1.5.90` → `v2.1.5.1`)

| # | CVE | Bug Class (CWE) | File / Function | Baseline Blind (`Cppcheck`/`scan-build`/`Infer`/`GCC`/`Semgrep`) | CodeQL Blind (`cpp-security-extended`) | CodeQL Targeted (Custom `.ql`) |
|---:|---|---|---|---|---|---|
| 1 | `CVE-2018-1152` | Int Overflow / Div-by-Zero (`CWE-190`/`369`) | `rdbmp.c:579` (`start_input_bmp`) | Missed | Missed | **Detected (`v1.5.90`) → Fixed (`v2.1.5.1`)** (`q1`) |
| 2 | `CVE-2018-20330` | Integer Overflow (`CWE-190`) | `turbojpeg.c:2002` (`tjLoadImage`) | Missed | **Detected (`v1.5.90`) → Fixed (`v2.1.5.1`)** | **Detected (`v1.5.90`) → Fixed (`v2.1.5.1`)** (`q1`) |
| 3 | `CVE-2020-17541` | Stack Buffer Overflow (`CWE-121`) | `jchuff.c` (Huffman encoder) | Missed | Missed | Missed *(requires bit-stream state)* |
| 4 | `CVE-2020-35538` | NULL Pointer Deref (`CWE-476`) | `jdapistd.c:325` (`read_and_discard_scanlines`) | Missed | Missed | **Detected (`v1.5.90`: `:325,326,335`) → Main deref sites fixed (`v2.1.5.1`)** (`q3`; only 1 indirect restore line `:369` remains) |
| 5 | `CVE-2018-11813` | Infinite Loop / DoS (`CWE-835`) | `rdtarga.c:132,163` (`read_non_rle_pixel`) | Missed | Missed | **Detected (`v1.5.90`) → Fixed (`v2.1.5.1`)** (`q4`) |
| 6 | `CVE-2018-14498` | Heap Buffer Over-read (`CWE-125`) | `rdbmp.c:181,200-211` (`get_8bit_row`) | Missed | Missed | **Detected (`v1.5.90`: 8 hits) → Fixed (`v2.1.5.1`: 0 hits)** (`q2`, verified `cmaplen` guard; `rdtarga.c` also `3 → 0`) |
| 7 | `CVE-2018-19664` | Heap Buffer Over-read (`CWE-125`) | `wrbmp.c` (`put_pixel_rows`) | Missed | Missed | Flagged `write_colormap` (`q2`, not exact `put_pixel_rows` patch proof) |
| 8 | `CVE-2020-13790` | Heap Buffer Over-read (`CWE-125`) | `rdppm.c:421` (`get_rgb_row`) | Missed | Missed | Flagged (`q2`), also fires in `v2.1.5.1` *(fix enlarges `rescale` table)* |
| 9 | `CVE-2021-46822` | Heap Buffer Overflow (`CWE-787`) | `rdppm.c:534-544` (`get_word_rgb_row`) | Missed | Missed | Flagged (`q2`), also fires in `v2.1.5.1` *(requires cross-function `tjLoadImage` buffer size)* |
| + | *TV2 AFL++ New Finding* | Signed Int Overflow (`CWE-190`) | `rdbmp.c:590` (`biWidth * 4`) | Missed | Missed | **Detected (`v1.5.90`) → Fixed (`v2.1.5.1`)** (`q1`) |

---

## 5. Notable True Positives & Root Causes of False Positives

### True Positives Confirmed Across Multiple Tools (Outside the 9 Target CVEs)
1. **`turbojpeg.c:639–640` (`tjCompress2` — `Memory leak`, `scan-build` & Meta Infer, `v1.5.90` only):**
   - `row_pointer` is allocated before `setCompDefaults()`. Early error exit skips `bailout:` and leaks `row_pointer`. **Fixed in `v2.1.5.1`** (confirmed clean by both `scan-build` and Meta Infer).
2. **`turbojpeg.c:676, 680` (`tjCompress` — uninitialized read of `size`, `scan-build` & Meta Infer, both versions):**
   - Early error exits inside `tjCompress2()` leave `size` uninitialized before `*jpegSize = size;`.
3. **`md5.c:321` (`cpp/memset-may-be-deleted`, CodeQL Blind, `v1.5.90` only):**
   - Sensitive buffer zeroing via `memset` eligible for dead-store elimination; **fixed in `v2.1.5.1`**.
4. **`wrjpgcom.c:455, 471` (`cpp/unbounded-write`, CodeQL Blind, both versions):**
   - `strcpy`/`strcat` from CLI argument into fixed-size buffer.

### Root Causes of False Positives (Empirically Verified via Tuning)
1. **Unmodeled `longjmp` (`ERREXIT` / `ERREXIT1`):** `libjpeg-turbo` terminates error paths via `setjmp`/`longjmp` inside `ERREXIT*`. Default Cppcheck, `scan-build`, Meta Infer, and GCC `-fanalyzer` assume `ERREXIT` can return, causing >50% of all alerts. Declaring `ERREXIT*` as `noreturn` reduced Cppcheck priority alerts by **50.5% (`v1.5.90`) / 62.9% (`v2.1.5.1`, 56→0 warnings)**, `scan-build` alerts by **51.3% / 51.9%** (eliminating 100% of `ERREXIT` FPs in the 8 CVE files), and GCC `-fanalyzer` alerts from **5→0 (-100%)** — with **zero loss of true positives**.
2. **Data-Driven Invariant & Inter-Procedural Blindness:** Even targeted AST/CodeQL queries (`q2`, `q3`) struggle to verify patches that rely on global table sizing (`rescale` in `rdppm.c`) or inter-procedural initialization invariants (`jdmaster.c` → `jdapistd.c`). This directly motivates combining SAST with **Fuzzing (TV1/TV2)** and **Bounded Model Checking (TV4)**.

---

## 6. Cross-Team Bonus: Bug Injection Sensitivity Test (`tv4/bonus/inject_bugs.py`)

To evaluate SAST sensitivity against newly introduced regressions (unknown to default rulesets), we applied TV4's `tv4/bonus/inject_bugs.py` to clean `libjpeg-turbo v2.1.5.1` (3 artificial bugs across `rdbmp.c`, `rdppm.c`, `turbojpeg.c`) and scanned the injected codebase with 5 SAST configurations:

| Injected Bug (TV4 `inject_bugs.py`) | Cppcheck | Clang `scan-build` (+`ArrayBoundV2`+`Taint`) | GCC 11.5 `-fanalyzer` | CodeQL Blind (`cpp-security-extended`) | **CodeQL Targeted (`q1–q4`)** |
| --- | :---: | :---: | :---: | :---: | :---: |
| **`TV4_INJECTED_BUG_1`** (`rdbmp.c:585`, removed 64-bit overflow guard on `biWidth * 3`, `CWE-190`) | Missed (`0` new) | Missed | Missed | Missed *(32-bit `JDIMENSION` cast, not promoted to 64-bit `size_t`)* | **Detected (`rdbmp.c:585`)** (`0` on clean `v2.1.5.1` → `1` on injected!) |
| **`TV4_INJECTED_BUG_2`** (`rdppm.c:547`, off-by-one heap write `if (col == 1) ptr[ps] = 0;`, `CWE-787`) | Missed | Missed | Missed | Missed | Missed *(requires dynamic heap size tracking)* |
| **`TV4_INJECTED_BUG_3`** (`turbojpeg.c:2135`, removed `!width \|\| !height` NULL checks, `CWE-476`) | Missed | Missed | Missed | Missed | Missed *(API-level NULL contract outside `cinfo->cconvert`)* |
| **Total Bug-Injection Recall** | **0 / 3** | **0 / 3** | **0 / 3** | **0 / 3** | **1 / 3 (`TV4_INJECTED_BUG_1`)** |

**Key takeaway:** All 4 blind SAST tools scored **0/3** on injected regressions, whereas the domain-specific regression query (`q1_signed_dim_mul.ql`) immediately caught **`TV4_INJECTED_BUG_1`** (`rdbmp.c:585`) the moment the 64-bit overflow guard was removed — demonstrating the practical value of CI/CD regression SAST rules alongside **Fuzzing + ASan (TV1/TV2)** and **Bounded Model Checking (TV4)** for heap/API-contract bugs.

---

## 7. Artifacts & Reproducibility
- **Baseline results (Cppcheck & `scan-build`):** `static/results/cppcheck_*.xml`, `static/results/scan_build_*/`, `static/results/static_findings_all.csv`, `static/results/static_findings_priority.csv`, `static/results/timing.csv`
- **Extended 6-tool, tuning & Bug-Injection results:** `static/results/advanced/`
  - CodeQL Blind & AST-Refined Targeted SARIF: `codeql_blind_v1590.sarif`, `codeql_blind_v2151.sarif`, `codeql_targeted_v1590.sarif`, `codeql_targeted_v2151.sarif`
  - Bug-Injection sensitivity artifacts: `injected_bugs.diff`, `codeql_targeted_v2151_inj.sarif`, `codeql_blind_v2151_inj.sarif`, `cppcheck_inj.xml`, `gcc_inj.log`, `scan_build_inj.log`
  - Meta Infer reports: `infer_v1590_report.json`, `infer_v2151_report.json`
  - GCC `-fanalyzer` logs (blind & tuned): `gcc_v1590_blind.log`, `gcc_v2151_blind.log`, `gcc_v1590_tuned.log`, `gcc_v2151_tuned.log`
  - Semgrep Blind & Targeted JSON: `semgrep_blind_*.json`, `semgrep_targeted_*.json`
  - Tuned Cppcheck XML & `scan-build` logs: `cppcheck_*_tuned.xml`, `scan_build_*_tuned.log`
- **Custom rules & tuning configs:**
  - `static/rules/libjpeg.cfg`
  - `static/rules/codeql_custom/` (`qlpack.yml`, `q1_signed_dim_mul.ql`, `q2_unchecked_table_index.ql`, `q3_null_cconvert_deref.ql`, `q4_missing_eof_loop.ql`)
  - `static/rules/semgrep_custom.yml`
