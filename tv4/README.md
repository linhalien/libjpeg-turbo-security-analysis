# TV4 (Huy) — Bounded Model Checking (ESBMC/CBMC) & Bonus (Bug Injection + Patching)

Nhánh này chứa toàn bộ code cho **TV4 (Huy)** trên cặp phiên bản thống nhất **`libjpeg-turbo v1.5.90` vs `v2.1.5.1`**:
1. **Bounded Model Checking (`tv4/harnesses/` + `tv4/scripts/run_bmc.sh`):** 5 standalone C harnesses mô hình hóa đúng logic dễ lỗi của 5 CVE thuộc **4 họ lỗi khác nhau**:
   - `cve_2018_1152_divzero.c`: Divide-by-Zero (`CWE-369`, `rdbmp.c`)
   - `cve_2018_20330_intoverflow.c`: Integer Overflow (`CWE-190`, `turbojpeg.c`)
   - `cve_2018_14498_bmp_oob.c`: Heap Buffer Over-read (`CWE-125`, `rdbmp.c`)
   - `cve_2020_13790_ppm_oob.c`: Heap Buffer Over-read (`CWE-125`, `rdppm.c`)
   - `cve_2021_46822_ppm16_oob.c`: Heap Buffer Overflow WRITE (`CWE-787`, `rdppm.c`)
2. **Bonus Bug Injection (`tv4/bonus/inject_bugs.py`):** Cấy 3 lỗi nhân tạo (Integer Overflow, Off-by-One Heap Write, NULL Pointer Dereference) vào `v2.1.5.1` để cả nhóm test độ nhạy của Static / Fuzzing / BMC.
3. **Bonus Patch Verification (`tv4/bonus/patch_cve_2018_14498.sh`):** Vá `CVE-2018-14498` trên `v1.5.90` và verify sạch bằng cả ASan lẫn ESBMC/CBMC (`-DPATCHED`).

## Hướng dẫn chạy trong Docker

### Bước 1: Build Docker image TV4 (có sẵn CBMC + ESBMC)
```powershell
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker build -t libjpeg-tv4-env -f docker/Dockerfile.tv4 .
docker run -it --rm -v "${PWD}:/workspace" --name tv4_bmc libjpeg-tv4-env bash
```

### Bước 2: Chạy ESBMC và CBMC (`--unwind 8`) để sinh Counterexample
```bash
chmod +x tv4/scripts/*.sh tv4/bonus/*.sh tv4/bonus/*.py
./tv4/scripts/run_bmc.sh
```
Kiểm tra `tv4/results/bmc_summary.csv` và các file log trong `tv4/results/bmc_logs/`:
- Bản **`v1.5.90`** phải cho **`VERIFICATION_FAILED (Counterexample)`** kèm giá trị cụ thể gây lỗi (`biWidth=1073741824`, `t >= biClrUsed`...).
- Bản **`v2.1.5.1` (`-DPATCHED`)** phải cho **`VERIFICATION_SUCCESSFUL`**.

### Bước 3: Chạy Bonus Bug Injection & Patch Verification
```bash
# 1. Cấy 3 lỗi nhân tạo vào targets/libjpeg-turbo-2.1.5.1-injected
python3 tv4/bonus/inject_bugs.py

# 2. Tự test lại ESBMC/CBMC và giao thư mục injected (hoặc tv4/results/injected_bugs.diff) cho TV1/TV2/TV3 test độ nhạy

# 3. Vá CVE-2018-14498 trên v1.5.90 và verify bằng ASan
./tv4/bonus/patch_cve_2018_14498.sh
```
