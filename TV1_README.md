# TV1 (Hải) — CLI Fuzzing & Baseline Verification (`libjpeg-turbo` v1.5.90 vs v2.1.5.1)

Nhánh này nâng cấp pipeline CLI Fuzzing sang cặp phiên bản thống nhất của cả nhóm:
- **Target chứa lỗi:** `libjpeg-turbo v1.5.90`
- **Bản đã vá đối chiếu:** `libjpeg-turbo v2.1.5.1`

## 1. Phạm vi 5 CVE phía CLI của TV1
| CVE | Loại lỗi | Binary & Cờ CLI | File / Hàm |
|---|---|---|---|
| `CVE-2018-14498` | Heap Buffer Over-read (`CWE-125`) | `cjpeg` | `rdbmp.c` (`get_8bit_row`) |
| `CVE-2020-13790` | Heap Buffer Over-read (`CWE-125`) | `cjpeg` | `rdppm.c` (`get_rgb_row`) |
| `CVE-2018-11813` | Infinite EOF Loop / DoS (`CWE-835`) | `cjpeg -targa` | `rdtarga.c` (`read_non_rle_pixel`) |
| `CVE-2018-19664` | Heap Buffer Over-read (`CWE-125`) | `djpeg -bmp -colors 256` | `wrbmp.c` (`put_pixel_rows`) |
| `CVE-2020-17541` | Stack Buffer Overflow (`CWE-121`) | `jpegtran -rotate 90` | `jchuff.c` (Huffman encoder) |

> **Lưu ý từ đợt rà soát seed cũ:**
> 1. Các bản cũ chạy trên `v2.0.1` nên không chạm `CVE-2018-14498` và `CVE-2018-11813`. Bản `v1.5.90` chứa đủ cả 5 CVE CLI trên.
> 2. Chế độ `seeded` cũ bị `0 crashes` vì đưa thẳng file PoC đã crash vào `-i` (AFL++ loại bỏ seed crash lúc dry-run). Pipeline mới tách riêng `seeds/poc_targeted/` (chỉ để verify baseline) và `seeds/near_poc/` (ảnh hợp lệ gần ngưỡng lỗi để AFL++ tự đột biến).
> 3. Đã bổ sung `seed_ppm_lowmaxval.ppm` (`maxval=15`) vì ảnh từ ImageMagick mặc định có `maxval=255`, không bao giờ đi vào nhánh `rescale[]` của `CVE-2020-13790`.

## 2. Cách chạy lại từ đầu trong Docker

### Bước 1: Build & Start Container
Trên **WSL2** hoặc **PowerShell** tại thư mục gốc repo:
```powershell
# PowerShell:
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker run -it --rm -v "${PWD}:/workspace" --name tv1_fuzz libjpeg-fuzz-env bash
```
*(Nếu chạy trên WSL2, nhớ chạy `echo core | sudo tee /proc/sys/kernel/core_pattern` ngoài host trước).*

### Bước 2: Build 5 biến thể binary (`cjpeg`, `djpeg`, `jpegtran`) + Sinh Seed & Verify 5 PoCs
Bên trong container (`/workspace`):
```bash
chmod +x scripts/*.sh scripts/*.py
./scripts/build_asan.sh
./scripts/generate_seeds.sh
./scripts/verify_baseline.sh
```
Kiểm tra output bảng verify và các file log trong `results/poc_verify_logs/` (`v1.5.90` phải nổ ASan hoặc timeout 3s, `v2.1.5.1` phải sạch).

### Bước 3: Chạy AFL++ & Đo `llvm-cov` (`-O0`) theo schema CSV chung
```bash
# Chạy tuần tự hoặc phân chia theo target:
./scripts/run_fuzz_and_cov.sh cjpeg unguided 5
./scripts/run_fuzz_and_cov.sh cjpeg near_poc 5
./scripts/run_fuzz_and_cov.sh cjpeg_targa near_poc 3
./scripts/run_fuzz_and_cov.sh djpeg unguided 4
./scripts/run_fuzz_and_cov.sh jpegtran unguided 4
```
Kết quả coverage tự động ghi về `results/cli_coverage.csv` theo đúng format chung với TV2 (`time_hour,tool,target,mode,execs_per_sec,line_cov_pct,region_cov_pct,branch_cov_pct,crashes_found,hangs_found`).

### Bước 4: Triage Crashes & Hangs
```bash
python3 scripts/triage_crashes.py --target cjpeg --crashes-dir results/out_cjpeg_near_poc/default/crashes
python3 scripts/triage_crashes.py --target cjpeg_targa --crashes-dir results/out_cjpeg_targa_near_poc/default/hangs
python3 scripts/triage_crashes.py --target djpeg --crashes-dir results/out_djpeg_unguided/default/crashes
python3 scripts/triage_crashes.py --target jpegtran --crashes-dir results/out_jpegtran_unguided/default/crashes
```
