#!/usr/bin/env python3
"""
Bonus Bug Injection Script (TV4):
Clones clean libjpeg-turbo v2.1.5.1 (or reads an existing source copy) and
injects 3 distinct artificial bugs into core files, saving a unified diff to
tv4/results/injected_bugs.diff for cross-team sensitivity testing:
  1. TV4_INJECTED_BUG_1 (rdbmp.c): Integer Overflow (CWE-190)
  2. TV4_INJECTED_BUG_2 (rdppm.c): Off-by-One Heap Write (CWE-787)
  3. TV4_INJECTED_BUG_3 (turbojpeg.c): Missing NULL Check / Null Deref (CWE-476)
"""
import argparse
import difflib
import os
import shutil
import subprocess
from pathlib import Path

INJECTIONS = [
    {
        "id": "TV4_INJECTED_BUG_1",
        "file": "rdbmp.c",
        "old": (
            "    if ((unsigned long long)biWidth * 3ULL > 0xFFFFFFFFULL)\n"
            "      ERREXIT(cinfo, JERR_WIDTH_OVERFLOW);\n"
            "    row_width = (JDIMENSION)biWidth * 3;"
        ),
        "new": (
            "    /* TV4_INJECTED_BUG_1: removed 64-bit integer overflow guard */\n"
            "    row_width = (JDIMENSION)(biWidth * 3);"
        ),
    },
    {
        "id": "TV4_INJECTED_BUG_2",
        "file": "rdppm.c",
        "old": (
            "    if (aindex >= 0)\n"
            "      ptr[aindex] = MAXJSAMPLE;\n"
            "    ptr += ps;\n"
            "  }"
        ),
        "new": (
            "    if (aindex >= 0)\n"
            "      ptr[aindex] = MAXJSAMPLE;\n"
            "    /* TV4_INJECTED_BUG_2: off-by-one heap write on final pixel */\n"
            "    if (col == 1)\n"
            "      ptr[ps] = 0;\n"
            "    ptr += ps;\n"
            "  }"
        ),
    },
    {
        "id": "TV4_INJECTED_BUG_3",
        "file": "turbojpeg.c",
        "old": (
            "  if (!filename || !width || align < 1 || !height || !pixelFormat ||\n"
            "      *pixelFormat < TJPF_UNKNOWN || *pixelFormat >= TJ_NUMPF)"
        ),
        "new": (
            "  /* TV4_INJECTED_BUG_3: removed NULL pointer checks for width & height */\n"
            "  if (!filename || align < 1 || !pixelFormat ||\n"
            "      *pixelFormat < TJPF_UNKNOWN || *pixelFormat >= TJ_NUMPF)"
        ),
    },
]


def main():
    ap = argparse.ArgumentParser(description="Inject 3 artificial bugs into libjpeg-turbo v2.1.5.1.")
    ap.add_argument("--src", default=None, help="Existing clean v2.1.5.1 source directory (optional)")
    ap.add_argument("--out", default="/workspace/targets/libjpeg-turbo-2.1.5.1-injected", help="Output injected source directory")
    ap.add_argument("--diff", default="tv4/results/injected_bugs.diff", help="Output unified diff path")
    args = ap.parse_args()

    out_dir = Path(args.out)
    diff_path = Path(args.diff)
    diff_path.parent.mkdir(parents=True, exist_ok=True)

    if args.src:
        src_dir = Path(args.src)
        if not src_dir.is_dir():
            raise SystemExit(f"[ERROR] Source directory not found: {src_dir}")
        if out_dir.exists():
            shutil.rmtree(out_dir)
        shutil.copytree(src_dir, out_dir)
    else:
        if out_dir.exists():
            shutil.rmtree(out_dir)
        subprocess.run(
            [
                "git", "clone", "--depth", "1", "--branch", "2.1.5.1",
                "https://github.com/libjpeg-turbo/libjpeg-turbo.git", str(out_dir),
            ],
            check=True,
        )

    all_diffs = []
    for inj in INJECTIONS:
        target_file = out_dir / inj["file"]
        orig_text = target_file.read_text(encoding="utf-8")
        if inj["old"] not in orig_text:
            raise RuntimeError(f"[ERROR] Anchor not found for {inj['id']} in {target_file}")
        count = orig_text.count(inj["old"])
        if count != 1:
            raise RuntimeError(f"[ERROR] Expected 1 anchor match for {inj['id']}, got {count}")

        new_text = orig_text.replace(inj["old"], inj["new"], 1)
        target_file.write_text(new_text, encoding="utf-8")

        diff_lines = difflib.unified_diff(
            orig_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{inj['file']}",
            tofile=f"b/{inj['file']}",
        )
        all_diffs.extend(diff_lines)
        print(f"[+] Applied {inj['id']} to {inj['file']}")

    diff_path.write_text("".join(all_diffs), encoding="utf-8")
    print(f"[+] Injected source ready at {out_dir}")
    print(f"[+] Unified diff saved to {diff_path}")


if __name__ == "__main__":
    main()
