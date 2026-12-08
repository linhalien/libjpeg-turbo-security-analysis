# TV1 TODO Checklist — Hải (CLI Fuzzing)

- [ ] **1. Bổ sung 2 PoC JPEG còn lại (khuyến khích):** `generate_cli_pocs.py` đã tạo sẵn PoC cho `CVE-2018-14498` (BMP), `CVE-2020-13790` (PPM), và `CVE-2018-11813` (TGA). Tìm và lưu thêm 2 PoC công khai từ GitHub Issues / RedHat Bugzilla vào `seeds/poc_targeted/`:
  - [ ] `poc_cve_2018_19664.jpg` (cho `djpeg -bmp -colors 256`)
  - [ ] `poc_cve_2020_17541.jpg` (cho `jpegtran -rotate 90` — Stack Buffer Overflow)
- [ ] **2. Build lại toàn bộ binary trên `v1.5.90` & `v2.1.5.1`:** Chạy `./scripts/build_asan.sh` và kiểm tra `results/poc_verify_logs/changelog_check.txt`.
- [ ] **3. Sinh đầy đủ bộ seed & verify baseline:** Chạy `./scripts/generate_seeds.sh` và `./scripts/verify_baseline.sh`. Đảm bảo mọi PoC đều `PASS` (nổ ASan hoặc timeout 3s trên `v1.5.90` và sạch trên `v2.1.5.1`).
- [ ] **4. Chạy chiến dịch AFL++ + đo `llvm-cov` (`-O0`):**
  - [ ] `cjpeg` (`unguided` 5h + `near_poc` 5h)
  - [ ] `cjpeg_targa` (`near_poc` 2–3h, kiểm tra cả `saved_hangs` cho `CVE-2018-11813`)
  - [ ] `djpeg` (`unguided` 4h) & `jpegtran` (`unguided` 4h)
- [ ] **5. Lọc trùng & phân loại Crash/Hang (A/B/C):** Chạy `scripts/triage_crashes.py` trên các thư mục `crashes/` và `hangs/` có phát hiện lỗi, lưu `triage_summary.txt` + ASan log.
- [ ] **6. Test độ nhạy nhánh Bug Injection của Huy (TV4):** Khi TV4 tạo nhánh `bug_injected` (trên nền `v2.1.5.1`), build `cjpeg_injected_afl` và chạy fuzzing ngắn (1–2h) xem AFL++ có bắt được lỗi cấy vào không.
- [ ] **7. Tổng hợp phần báo cáo của TV1:** Viết file `results/TV1_REPORT.md` (Intro, Target `v1.5.90` vs `v2.1.5.1`, bảng verify 5 CVE CLI, bảng `cli_coverage.csv`, kết quả triage) và push nhánh `tv1-cli-fuzzing` lên GitHub.
