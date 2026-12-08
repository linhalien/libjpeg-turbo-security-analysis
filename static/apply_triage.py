#!/usr/bin/env python3
"""
Apply verified triage rules to static_findings_priority.csv for v1.5.90 vs v2.1.5.1.
Covers all CVE-file findings, Cppcheck errors, and known analyzer FP patterns.
"""
import csv
import os

PRIO_CSV = os.path.join("static", "results", "static_findings_priority.csv")


def classify(row):
    tool = row["tool"]
    rule = row["rule_id"]
    fname = row["file"]
    func = row.get("function", "")
    sev = row["severity"]
    existing_cve = row.get("cve_related", "").strip()

    if tool == "cppcheck":
        if rule in {"arrayIndexOutOfBoundsCond", "negativeIndex"}:
            return (
                "FP",
                "None",
                "Guard check calls ERREXIT (longjmp) before array access; Cppcheck lacks noreturn model.",
            )
        if rule == "nullPointerRedundantCheck" and fname in {"jdapistd.c", "turbojpeg.c"}:
            return (
                "FP",
                "None",
                "Null check calls ERREXIT/bailout before pointer dereference; Cppcheck lacks longjmp noreturn model.",
            )
        if rule == "shiftTooManyBitsSigned":
            return (
                "TP (Non-Security)",
                "None",
                "Portability/UB: shifting signed 32-bit int by 31 bits; not a security vulnerability on x86-64.",
            )
        if rule == "legacyUninitvar" and fname in {"jccoefct.c", "jctrans.c", "jdcoefct.c"}:
            return (
                "FP",
                "None",
                "buffer[ci] is initialized for ci in [0..comps_in_scan) before use in the next identical loop.",
            )
        if rule == "zerodiv" and fname == "jquant2.c":
            return (
                "FP",
                "None",
                "Color quantization boxes always contain >= 1 pixel (total > 0); Cppcheck cannot infer loop invariant.",
            )

    if tool == "scan-build":
        if rule == "Dead assignment":
            return (
                "TP (Non-Security)",
                "None",
                "Code quality: assigned value is never read.",
            )
        if rule == "Memory leak" and fname == "turbojpeg.c" and func == "tjCompress2":
            return (
                "TP (Non-Security)",
                "None",
                "Real memory leak in v1.5.90: early 'return -1' on setCompDefaults failure skips freeing row_pointer (fixed in v2.1.5.1).",
            )
        if rule == "Assigned value is garbage or undefined" and fname == "turbojpeg.c" and func == "tjCompress":
            return (
                "TP (Non-Security)",
                "None",
                "On early error return from tjCompress2 (before TJFLAG_NOREALLOC sets *jpegSize), stack var 'size' remains uninitialized.",
            )
        if rule == "Division by zero" and fname == "rdppm.c":
            return (
                "FP",
                "None",
                "maxval <= 0 is rejected earlier via ERREXIT; analyzer misses longjmp noreturn.",
            )
        if rule == "Function call with invalid argument" and fname == "rdbmp.c":
            return (
                "FP",
                "None",
                "headerSize bounds are checked with ERREXIT before fread; analyzer misses longjmp noreturn.",
            )
        if rule == "Dereference of null pointer" and fname in {"jdapistd.c", "jchuff.c", "jdhuff.c"}:
            return (
                "FP",
                "None",
                "Null check calls ERREXIT/ERREXIT1 (longjmp) before dereference; analyzer misses noreturn.",
            )
        if rule == "Out-of-bound access" and fname == "jchuff.c":
            return (
                "FP",
                "None",
                "dctbl/actbl bounds (< 0 || >= NUM_HUFF_TBLS) are checked via ERREXIT1 before array access.",
            )

    if row.get("in_cve_file") == "1" or sev == "error":
        return ("Needs Review", existing_cve or "None", "")

    return ("Untriaged (Non-CVE File)", existing_cve or "None", "Outside the 8 CVE target files.")


def main():
    if not os.path.exists(PRIO_CSV):
        print(f"[ERROR] {PRIO_CSV} not found. Run static/parse_results.py first.")
        return

    with open(PRIO_CSV, "r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
        if not rows:
            print("[WARN] No rows found in priority CSV.")
            return
        fieldnames = list(rows[0].keys())

    counts = {}
    for r in rows:
        status, cve, note = classify(r)
        r["triage_status"] = status
        r["cve_related"] = cve
        r["notes"] = note
        counts[status] = counts.get(status, 0) + 1

    with open(PRIO_CSV, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"[*] Updated triage annotations for {len(rows)} rows in {PRIO_CSV}")
    for k, v in sorted(counts.items()):
        print(f"    {k}: {v}")


if __name__ == "__main__":
    main()
