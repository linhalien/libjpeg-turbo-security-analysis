# TV4 TODO Checklist — Huy (Model Checking & Bonus)

- [ ] **1. Build Docker `libjpeg-tv4-env`:** Kiểm tra cả `esbmc --version` và `cbmc --version` hoạt động bên trong container.
- [ ] **2. Chạy `./tv4/scripts/run_bmc.sh` (`--unwind 8`):**
  - [ ] Xác nhận cả 5 harness đều ra `VERIFICATION_FAILED` (kèm **Counterexample**) trên mô hình `v1.5.90`.
  - [ ] Xác nhận cả 5 harness đều ra `VERIFICATION_SUCCESSFUL` trên mô hình `v2.1.5.1` (`-DPATCHED`).
  - [ ] Trích xuất 1–2 Counterexample tiêu biểu (ví dụ `biWidth = 1073741824` ở `CVE-2018-1152`) để đưa lên slide chứng minh ưu thế của Model Checking so với Fuzzing & Static.
- [ ] **3. Chạy Bonus Bug Injection (`python3 tv4/bonus/inject_bugs.py`):**
  - [ ] Lưu lại `tv4/results/injected_bugs.diff`.
  - [ ] Gửi đường dẫn/diff cho TV3 (Static), TV1/TV2 (Fuzzing) chạy lại để lập bảng **Tool Sensitivity (Công cụ nào bắt được lỗi nào trong 3 lỗi cấy vào)**.
- [ ] **4. Chạy Bonus Patch Verification (`./tv4/bonus/patch_cve_2018_14498.sh`):**
  - [ ] Xác nhận trước khi vá `cjpeg` nổ ASan trên `poc_cve_2018_14498.bmp`, sau khi vá chạy sạch.
- [ ] **5. Viết phần báo cáo của TV4:** Tạo `tv4/results/TV4_REPORT.md` (giải thích Bounded Model Checking, `--unwind 8`, phân tích Counterexample, kết quả Bug Injection & Patch) rồi push nhánh `tv4-model-checking` lên GitHub.
