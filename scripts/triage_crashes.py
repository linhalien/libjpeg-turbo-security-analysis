#!/usr/bin/env python3
"""
Triage and deduplicate AFL++ CLI crashes/hangs using ASan/UBSan stack traces
against libjpeg-turbo v1.5.90, classifying into:
  - group_a_target_cves (the 5 CLI target CVEs)
  - group_b_other_known (other known v1.5.90 bugs/files)
  - group_c_new_or_unknown
"""
import argparse
import hashlib
import re
import shutil
import subprocess
from pathlib import Path

TARGET_CONFIG = {
    "cjpeg": ("cjpeg", []),
    "cjpeg_targa": ("cjpeg", ["-targa"]),
    "djpeg": ("djpeg", ["-bmp", "-colors", "256"]),
    "jpegtran": ("jpegtran", ["-rotate", "90"]),
}

# Known signatures for the 5 CLI target CVEs on v1.5.90 (Group A)
GROUP_A_PATTERNS = [
    r"get_8bit_row",                                  # CVE-2018-14498 (rdbmp.c)
    r"get_rgb_row|get_text_rgb_row|get_word_rgb_row", # CVE-2020-13790 (rdppm.c)
    r"read_non_rle_pixel|read_rle_pixel|Timeout",     # CVE-2018-11813 (rdtarga.c)
    r"put_pixel_rows",                                # CVE-2018-19664 (wrbmp.c)
    r"encode_one_block|encode_mcu_huff",              # CVE-2020-17541 (jchuff.c)
]

# Other known v1.5.90 CVE/reader patterns (Group B)
GROUP_B_PATTERNS = [
    r"get_24bit_row|preload_image|start_input_bmp|rdbmp\.c",
    r"start_input_ppm|rdppm\.c",
    r"start_input_tga|rdtarga\.c",
    r"rdgif\.c|wrgif\.c|wrtarga\.c",
]


def run_asan(binary: Path, flags: list, crash_file: Path) -> str:
    cmd = [str(binary)] + flags + ["-outfile", "/dev/null", str(crash_file)]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=5,
        )
        return proc.stdout
    except subprocess.TimeoutExpired:
        return "ERROR: Timeout/InfiniteLoop: execution exceeded 5s"


def extract_signature(asan_output: str):
    if "Timeout/InfiniteLoop" in asan_output:
        return "timeout_loop", "Timeout:InfiniteLoop", [("infinite_loop", "rdtarga/cli")]
    err_match = re.search(
        r"ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer): ([\w-]+)",
        asan_output,
    )
    if err_match:
        err_type = f"{err_match.group(1)}:{err_match.group(2)}"
    else:
        ub_match = re.search(r"runtime error: ([^\n]+)", asan_output)
        err_type = f"UBSan:{ub_match.group(1)[:40]}" if ub_match else "Unknown"

    frames = re.findall(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(\S+)\s+(\S+)", asan_output)
    top_frames = frames[:3]
    sig_str = err_type + "|" + "|".join(f"{fn}@{loc}" for fn, loc in top_frames)
    sig_hash = hashlib.sha1(sig_str.encode()).hexdigest()[:10]
    return sig_hash, err_type, top_frames


def classify_crash(asan_output: str) -> str:
    for pat in GROUP_A_PATTERNS:
        if re.search(pat, asan_output):
            return "group_a_target_cves"
    for pat in GROUP_B_PATTERNS:
        if re.search(pat, asan_output):
            return "group_b_other_known"
    return "group_c_new_or_unknown"


def main():
    parser = argparse.ArgumentParser(description="Deduplicate and classify AFL++ CLI crashes/hangs.")
    parser.add_argument("--target", choices=sorted(TARGET_CONFIG.keys()), default="cjpeg")
    parser.add_argument("--crashes-dir", required=True, help="Path to AFL++ default/crashes or default/hangs")
    parser.add_argument("--binary", default=None, help="Override ASan binary path")
    parser.add_argument("--out-dir", default=None, help="Output triage directory")
    args = parser.parse_args()

    bin_name, flags = TARGET_CONFIG[args.target]
    binary = Path(args.binary or f"/workspace/build/{bin_name}_v1590_asan")
    out_dir = Path(args.out_dir or f"/workspace/results/crashes_{args.target}")
    crashes_dir = Path(args.crashes_dir)

    for grp in ("group_a_target_cves", "group_b_other_known", "group_c_new_or_unknown"):
        (out_dir / grp).mkdir(parents=True, exist_ok=True)

    seen_hashes = {}
    summary_lines = []

    for crash_file in sorted(crashes_dir.iterdir()):
        if not crash_file.is_file() or crash_file.name == "README.txt":
            continue
        output = run_asan(binary, flags, crash_file)
        sig_hash, err_type, top_frames = extract_signature(output)
        if sig_hash in seen_hashes:
            continue

        group = classify_crash(output)
        seen_hashes[sig_hash] = (crash_file.name, group, err_type, top_frames)

        dest_file = out_dir / group / f"{sig_hash}_{crash_file.name}"
        shutil.copy2(crash_file, dest_file)
        (out_dir / group / f"{sig_hash}_{crash_file.name}.asan.log").write_text(output, encoding="utf-8")

        frames_str = " -> ".join(f"{fn} ({loc})" for fn, loc in top_frames)
        summary_lines.append(f"[{group}] {sig_hash} | {err_type} | {frames_str} | sample={crash_file.name}")

    summary_path = out_dir / "triage_summary.txt"
    summary_path.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    print(f"[+] Triaged {len(seen_hashes)} unique crashes/hangs for {args.target}. Summary saved to {summary_path}")


if __name__ == "__main__":
    main()
