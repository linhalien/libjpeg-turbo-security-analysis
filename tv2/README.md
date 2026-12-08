# TV2 (Linh) — API Fuzzing (`libjpeg-turbo` v1.5.90 vs v2.1.5.1)

Nhánh này refactor pipeline API Fuzzing sang cặp **`v1.5.90` vs `v2.1.5.1`**, bổ sung kiểm tra 4 CVE đường API và chuẩn hóa phép đo `llvm-cov` (`-O0` + replay toàn bộ corpus) khớp 100% với TV1.

## 1. Kết quả kiểm tra bộ seed cũ của TV2 & các điểm đã nâng cấp
- **Điểm tốt giữ lại:** 4 ảnh trong `tv2/seeds/safe/` (`seed_8bit_palette.bmp`, `seed_pgm_8bit.pgm`, `seed_pgm_16bit.pgm`, `seed_ppm_8bit.ppm`) đều `< 1 KB` và 4 ảnh trong `tv2/seeds/jpeg/` (`testorig.jpg`...) đều chuẩn.
- **Điểm thiếu đã bổ sung:**
  1. Trước đây `persistent_harness.c` chỉ test mỗi `TJPF_GRAY` $\rightarrow$ không chạm tới lỗi 4-channel **`CVE-2018-1152` (Divide-by-Zero)** và **`CVE-2018-20330` (Integer Overflow)**. Đã sửa harness test cả `TJPF_GRAY` và `TJPF_RGBA`, kèm thêm `seed_24bit.bmp` và `seed_ppm_lowmaxval.ppm` trong `tv2/seeds/safe/`.
  2. Bổ sung harness mới `persistent_skip_scanlines_harness.c` + `repro_skip_scanlines.c` (đặt `do_fancy_upsampling = FALSE` + gọi `jpeg_skip_scanlines`) để chạm **`CVE-2020-35538` (NULL Pointer Dereference)**.
  3. **Sửa lệch phép đo coverage:** Trước đây TV2 build `-O1` và mới replay 4–10 input lẻ. Script `build_tv2.sh` & `run_campaign_and_cov.sh` giờ build `-O0` (khớp TV1) với cờ `-DSTANDALONE_REPLAY` để replay **toàn bộ corpus + crashes** theo từng giờ về `tv2/results/coverage/api_coverage.csv`.

## 2. Phạm vi 4 CVE phía API của TV2
| CVE | Loại lỗi | API / Harness |
|---|---|---|
| `CVE-2018-1152` | Divide-by-Zero (`SIGFPE`, `CWE-369`) | `tjLoadImage(..., TJPF_RGBA)` |
| `CVE-2018-20330` | Integer Overflow (`CWE-190`) | `tjLoadImage(..., TJPF_RGBA)` |
| `CVE-2021-46822` | Heap Buffer Overflow WRITE (`CWE-787`) | `tjLoadImage(..., TJPF_GRAY)` |
| `CVE-2020-35538` | NULL Pointer Dereference (`CWE-476`) | `jpeg_skip_scanlines` (`do_fancy_upsampling=FALSE`) |

## 3. Hướng dẫn chạy lại trong Docker

### Bước 1: Build Docker image TV2 (có sẵn HonggFuzz + matplotlib/pandas)
```powershell
docker build -t libjpeg-fuzz-env -f docker/Dockerfile .
docker build -t libjpeg-tv2-env -f docker/Dockerfile.tv2 .
docker run -it --rm -v "${PWD}:/workspace" --name tv2_fuzz libjpeg-tv2-env bash
```

### Bước 2: Build toàn bộ binaries & Verify 4 API CVEs
Bên trong container (`/workspace`):
```bash
chmod +x tv2/scripts/*.sh tv2/scripts/*.py
python3 tv2/scripts/generate_tv2_seeds_and_pocs.py
./tv2/scripts/build_tv2.sh
./tv2/scripts/verify_api_cves.sh
```

### Bước 3: Chạy song song/tuần tự AFL++ vs HonggFuzz (6h/campaign)
```bash
# So sánh Fuzzer Efficiency (cùng persistent API):
./tv2/scripts/run_campaign_and_cov.sh afl   tjloadimage   6
./tv2/scripts/run_campaign_and_cov.sh hfuzz tjloadimage   6

./tv2/scripts/run_campaign_and_cov.sh afl   tjdecompress2 6
./tv2/scripts/run_campaign_and_cov.sh hfuzz tjdecompress2 6

./tv2/scripts/run_campaign_and_cov.sh afl   skip_scanlines 4
./tv2/scripts/run_campaign_and_cov.sh hfuzz skip_scanlines 4
```

### Bước 4: Replay tất cả crash sang `v2.1.5.1`
```bash
./tv2/scripts/replay_crashes_v2151.sh
```
