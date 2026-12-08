#!/usr/bin/env python3
import os
import re
import csv
import subprocess
from pathlib import Path
from collections import defaultdict

ROOT = Path.cwd()
BASE = ROOT / "tv2/results/phase6_hfuzz_rerun_4h"
OUT = ROOT / "tv2/results/phase7_crash_analysis/hfuzz_v1590/all_replays"

TJ_BIN = ROOT / "tv2/build/v1590/repro_tjloadimage"
SKIP_BIN = ROOT / "tv2/build/v1590/repro_skip_scanlines"

TJ_DIR = BASE / "tjloadimage_v1590/crashes"
SKIP_DIR = BASE / "skip_scanlines_v1590/crashes"

OUT.mkdir(parents=True, exist_ok=True)
(OUT / "group_logs").mkdir(exist_ok=True)

ENV = os.environ.copy()
ENV["ASAN_OPTIONS"] = "abort_on_error=0:symbolize=1"
ENV["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=0"

def signature(output, returncode, timed_out):
    lines = output.splitlines()

    # UBSan: loại lỗi + vị trí source là dấu hiệu phân nhóm chính
    for i, line in enumerate(lines):
        if "runtime error:" in line:
            return "UBSAN | " + line.strip()

    # ASan: loại lỗi + stack frame đầu tiên có ý nghĩa
    for i, line in enumerate(lines):
        if "ERROR: AddressSanitizer:" in line:
            frames = []
            for x in lines[i+1:]:
                if re.match(r"\s*#\d+", x):
                    frames.append(re.sub(r"0x[0-9a-fA-F]+", "ADDR", x.strip()))
                    if len(frames) == 3:
                        break
            return "ASAN | " + line.strip() + " | " + " | ".join(frames)

    # ASan SEGV không có ERROR line
    for i, line in enumerate(lines):
        if "AddressSanitizer:DEADLYSIGNAL" in line:
            frame = next(
                (re.sub(r"0x[0-9a-fA-F]+", "ADDR", x.strip())
                 for x in lines[i+1:] if re.match(r"\s*#0", x)),
                "no stack"
            )
            return "ASAN-DEADLYSIGNAL | " + frame

    if timed_out:
        return "TIMEOUT"

    if returncode < 0:
        return f"SIGNAL | {-returncode}"

    if returncode != 0:
        # Lỗi ứng dụng không có sanitizer
        for line in lines:
            if line.startswith("[-]") or "Error" in line or "error:" in line:
                return "APP | " + line.strip()
        return f"EXIT | {returncode}"

    return "NO_ERROR"

groups = defaultdict(list)
rows = []

def run_one(target, crash, mode, command):
    try:
        p = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=ENV,
            timeout=3
        )
        output = p.stdout + "\n" + p.stderr
        rc = p.returncode
        timed_out = False
    except subprocess.TimeoutExpired as e:
        output = (e.stdout or "") + "\n" + (e.stderr or "")
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        rc = 124
        timed_out = True

    sig = signature(output, rc, timed_out)
    groups[(target, mode, sig)].append(str(crash))
    rows.append((target, mode, str(crash), rc, int(timed_out), sig))

def files_in(folder):
    return sorted(p for p in folder.rglob("*") if p.is_file())

print("=== TJLOADIMAGE: replay all crashes in gray/rgb/rgba ===", flush=True)
tj_files = files_in(TJ_DIR)
print(f"Crash files: {len(tj_files)}", flush=True)

for i, crash in enumerate(tj_files, 1):
    for mode in ("gray", "rgb", "rgba"):
        run_one("tjloadimage", crash, mode, [str(TJ_BIN), str(crash), mode])
    if i % 100 == 0:
        print(f"tjloadimage: {i}/{len(tj_files)}", flush=True)

print("=== SKIP_SCANLINES: replay all crashes ===", flush=True)
skip_files = files_in(SKIP_DIR)
print(f"Crash files: {len(skip_files)}", flush=True)

for i, crash in enumerate(skip_files, 1):
    run_one("skip_scanlines", crash, "skip=1",
            [str(SKIP_BIN), str(crash), "1"])
    if i % 100 == 0:
        print(f"skip_scanlines: {i}/{len(skip_files)}", flush=True)

# Chi tiết từng crash
with (OUT / "all_replays.csv").open("w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["target", "mode", "crash_file", "exit_code",
                "timed_out", "signature"])
    w.writerows(rows)

# Nhóm lỗi và lưu log đại diện cho từng nhóm
with (OUT / "groups.csv").open("w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["group_id", "target", "mode", "count", "signature",
                "representative_crash"])
    for n, ((target, mode, sig), members) in enumerate(
        sorted(groups.items(), key=lambda x: (-len(x[1]), x[0][0], x[0][1])), 1
    ):
        w.writerow([n, target, mode, len(members), sig, members[0]])

        crash = Path(members[0])
        binary = TJ_BIN if target == "tjloadimage" else SKIP_BIN
        args = [str(binary), str(crash)]
        if target == "tjloadimage":
            args.append(mode)
        else:
            args.append("1")

        try:
            p = subprocess.run(args, capture_output=True, text=True,
                               errors="replace", env=ENV, timeout=5)
            log = p.stdout + "\n" + p.stderr
        except subprocess.TimeoutExpired as e:
            log = str(e.stdout or "") + "\n" + str(e.stderr or "")
        (OUT / "group_logs" / f"group_{n:03}.log").write_text(
            f"TARGET={target}\nMODE={mode}\nCOUNT={len(members)}\n"
            f"SIGNATURE={sig}\nREPRESENTATIVE={crash}\n\n{log}"
        )

print("\n=== DONE ===")
print(f"Total replay attempts: {len(rows)}")
print(f"Unique groups: {len(groups)}")
print(f"CSV: {OUT / 'groups.csv'}")
print(f"All replay results: {OUT / 'all_replays.csv'}")
print(f"Representative logs: {OUT / 'group_logs'}")
