#!/usr/bin/env python3
"""
Parse full-repo Cppcheck XML and Clang scan-build HTML reports for libjpeg-turbo
v1.5.90 (vulnerable) vs v2.1.5.1 (patched).
"""
import csv
import glob
import os
import re
import xml.etree.ElementTree as ET

RESULTS_DIR = os.path.join("static", "results")
VERSIONS = [("v1.5.90", "v1590"), ("v2.1.5.1", "v2151")]

CVE_TARGET_FILES = {
    "rdbmp.c",
    "rdppm.c",
    "rdtarga.c",
    "wrbmp.c",
    "turbojpeg.c",
    "jchuff.c",
    "jdapistd.c",
    "jutils.c",
}

CVE_FUNC_MAP = {
    ("rdbmp.c", "start_input_bmp"): "CVE-2018-1152 (candidate)",
    ("rdbmp.c", "get_8bit_row"): "CVE-2018-14498 (candidate)",
    ("rdppm.c", "get_rgb_row"): "CVE-2020-13790 (candidate)",
    ("rdppm.c", "get_word_rgb_row"): "CVE-2021-46822 (candidate)",
    ("rdtarga.c", "get_8bit_row"): "CVE-2018-11813 (candidate)",
    ("rdtarga.c", "get_16bit_row"): "CVE-2018-11813 (candidate)",
    ("rdtarga.c", "get_24bit_row"): "CVE-2018-11813 (candidate)",
    ("rdtarga.c", "read_rle_pixel"): "CVE-2018-11813 (candidate)",
    ("rdtarga.c", "read_non_rle_pixel"): "CVE-2018-11813 (candidate)",
    ("wrbmp.c", "put_pixel_rows"): "CVE-2018-19664 (candidate)",
    ("turbojpeg.c", "tjLoadImage"): "CVE-2018-20330 / CVE-2018-1152 (candidate)",
    ("jchuff.c", "encode_one_block"): "CVE-2020-17541 (candidate)",
    ("jchuff.c", "encode_mcu_huff"): "CVE-2020-17541 (candidate)",
    ("jdapistd.c", "jpeg_skip_scanlines"): "CVE-2020-35538 (candidate)",
    ("jutils.c", "jcopy_sample_rows"): "CVE-2020-35538 (candidate)",
}

FIELDNAMES = [
    "version",
    "tool",
    "severity",
    "rule_id",
    "file",
    "line",
    "function",
    "in_cve_file",
    "message",
    "triage_status",
    "cve_related",
    "notes",
]


def parse_cppcheck(xml_path, version_label):
    rows = []
    if not os.path.exists(xml_path):
        print(f"[WARN] Missing {xml_path}")
        return rows

    root = ET.parse(xml_path).getroot()
    for err in root.findall(".//errors/error"):
        loc = err.find("location")
        file_path = loc.attrib.get("file", "") if loc is not None else ""
        line = loc.attrib.get("line", "") if loc is not None else ""
        fname = os.path.basename(file_path) if file_path else ""
        rows.append(
            {
                "version": version_label,
                "tool": "cppcheck",
                "severity": err.attrib.get("severity", ""),
                "rule_id": err.attrib.get("id", ""),
                "file": fname,
                "line": line,
                "function": "",
                "in_cve_file": int(fname in CVE_TARGET_FILES),
                "message": err.attrib.get("msg", "").replace("\n", " "),
                "triage_status": "",
                "cve_related": "",
                "notes": "",
            }
        )
    return rows


def extract_comment(html_text, key):
    m = re.search(rf"<!--\s*{key}\s+(.*?)\s*-->", html_text)
    return m.group(1).strip() if m else ""


def parse_scan_build(scan_dir, version_label):
    rows = []
    html_files = sorted(
        glob.glob(os.path.join(scan_dir, "**", "report-*.html"), recursive=True)
    )
    for html_path in html_files:
        with open(html_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read(8192)

        bug_desc = extract_comment(content, "BUGDESC")
        bug_type = extract_comment(content, "BUGTYPE")
        bug_cat = extract_comment(content, "BUGCATEGORY")
        bug_file = extract_comment(content, "BUGFILE")
        bug_line = extract_comment(content, "BUGLINE")
        func_name = extract_comment(content, "FUNCTIONNAME")

        fname = os.path.basename(bug_file) if bug_file else ""
        cve_hint = CVE_FUNC_MAP.get((fname, func_name), "")
        rows.append(
            {
                "version": version_label,
                "tool": "scan-build",
                "severity": bug_cat or "warning",
                "rule_id": bug_type,
                "file": fname,
                "line": bug_line,
                "function": func_name,
                "in_cve_file": int(fname in CVE_TARGET_FILES),
                "message": bug_desc.replace("\n", " "),
                "triage_status": "",
                "cve_related": cve_hint,
                "notes": "",
            }
        )
    return rows


def write_csv(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def main():
    all_rows = []
    for ver_label, tag in VERSIONS:
        xml_path = os.path.join(RESULTS_DIR, f"cppcheck_{tag}.xml")
        scan_dir = os.path.join(RESULTS_DIR, f"scan_build_{tag}")
        all_rows.extend(parse_cppcheck(xml_path, ver_label))
        all_rows.extend(parse_scan_build(scan_dir, ver_label))

    priority_rows = [
        r
        for r in all_rows
        if r["tool"] == "scan-build"
        or r["severity"] in {"error", "warning", "portability"}
    ]

    all_csv = os.path.join(RESULTS_DIR, "static_findings_all.csv")
    prio_csv = os.path.join(RESULTS_DIR, "static_findings_priority.csv")
    write_csv(all_csv, all_rows)
    write_csv(prio_csv, priority_rows)

    print(f"[*] Exported {len(all_rows)} total findings -> {all_csv}")
    print(f"[*] Exported {len(priority_rows)} priority findings -> {prio_csv}\n")

    for ver_label, _ in VERSIONS:
        sub_all = [r for r in all_rows if r["version"] == ver_label]
        sub_prio = [r for r in priority_rows if r["version"] == ver_label]
        cpp_all = sum(1 for r in sub_all if r["tool"] == "cppcheck")
        sb_all = sum(1 for r in sub_all if r["tool"] == "scan-build")
        in_cve = sum(1 for r in sub_prio if r["in_cve_file"])
        print(
            f"[{ver_label}] total={len(sub_all)} (cppcheck={cpp_all}, scan-build={sb_all}) | "
            f"priority={len(sub_prio)} (in_cve_files={in_cve})"
        )

    v_old = {(r["tool"], r["file"], r["rule_id"], r["function"]) for r in priority_rows if r["version"] == "v1.5.90"}
    v_new = {(r["tool"], r["file"], r["rule_id"], r["function"]) for r in priority_rows if r["version"] == "v2.1.5.1"}
    print("\n=== VERSION DIFF (PRIORITY FINDINGS: v1.5.90 vs v2.1.5.1) ===")
    print(f"  Only in v1.5.90 (fixed/changed in v2.1.5.1): {len(v_old - v_new)}")
    for item in sorted(v_old - v_new):
        print(f"    - {item}")
    print(f"  Only in v2.1.5.1 (new in v2.1.5.1):          {len(v_new - v_old)}")
    for item in sorted(v_new - v_old):
        print(f"    + {item}")

    print("\n=== PRIORITY FINDINGS IN 8 CVE FILES ===")
    for r in priority_rows:
        if r["in_cve_file"]:
            cve_tag = f" [CVE_HINT: {r['cve_related']}]" if r["cve_related"] else ""
            print(
                f"[{r['version']}] {r['tool']:10s} | {r['severity']:18s} | "
                f"{r['file']}:{r['line']} ({r['function']}) | {r['rule_id']} | {r['message']}{cve_tag}"
            )


if __name__ == "__main__":
    main()
