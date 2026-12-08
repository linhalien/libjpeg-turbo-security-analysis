# TV2 TODO Checklist — Linh (API Fuzzing)

- [ ] **1. Build Docker `libjpeg-tv2-env` & `build_tv2.sh`:** Build thành công 3 nhóm binary (`repro_*`, `afl_*`, `hfuzz_*`, `cov_*` với `-O0`) cho `v1.5.90` và `v2.1.5.1`.
- [ ] **2. Verify đủ 4 CVE API trước khi fuzz:** Chạy `./tv2/scripts/verify_api_cves.sh` và kiểm tra cả 4 PoC (`CVE-2018-1152` SIGFPE, `CVE-2018-20330` Int Overflow, `CVE-2021-46822` Heap Write, `CVE-2020-35538` NULL Deref) đều nổ trên `v1.5.90` và sạch trên `v2.1.5.1`.
- [ ] **3. Chạy lại AFL++ và HonggFuzz trên `v1.5.90` + đo `llvm-cov` (`-O0`) toàn corpus:**
  - [ ] `tjloadimage`: AFL++ (6h) vs HonggFuzz (6h)
  - [ ] `tjdecompress2`: AFL++ (6h) vs HonggFuzz (6h)
  - [ ] `skip_scanlines`: AFL++ (4h) vs HonggFuzz (4h)
- [ ] **4. Chạy Cross-version Replay sang `v2.1.5.1`:** Chạy `./tv2/scripts/replay_crashes_v2151.sh` để xác nhận toàn bộ crash sinh ra ở `v1.5.90` đều sạch ở `v2.1.5.1`.
- [ ] **5. Vẽ lại biểu đồ từ CSV chung (`results/cli_coverage.csv` + `tv2/results/coverage/api_coverage.csv`):**
  - [ ] Biểu đồ 1 (**Fuzzer Efficiency**): `AFL++ API` vs `HonggFuzz API` (cùng interface persistent, cùng `-O0` LLVM coverage).
  - [ ] Biểu đồ 2 (**Interface Overhead**): `AFL++ CLI (TV1)` vs `AFL++ API (TV2)`.
- [ ] **6. Test độ nhạy nhánh Bug Injection của Huy (TV4):** Chạy replay/fuzz ngắn trên nhánh `bug_injected` (nền `v2.1.5.1`) xem API fuzzer có bắt được lỗi nhân tạo không.
- [ ] **7. Cập nhật báo cáo TV2 & push nhánh `tv2-api-fuzzing` lên GitHub.**
