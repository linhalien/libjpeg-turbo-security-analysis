import csv
import re
from pathlib import Path
from collections import defaultdict

ROOT = Path("tv2/results/phase7_crash_analysis/afl/skip_scanlines")
LOGS = ROOT / "logs"

groups = defaultdict(list)
unclassified = []

for path in sorted(LOGS.glob("*.log")):
    name = path.name
    version = "v1590" if "_v1590.log" in name else (
        "v2151" if "_v2151.log" in name else None
    )
    if not version:
        continue

    content = path.read_text(errors="replace")

    ubsan = re.search(r"runtime error: (.+)", content)
    asan = re.search(
        r"ERROR: AddressSanitizer: (.+?)(?:\n|$)", content
    )
    summary = re.search(
        r"SUMMARY: (?:AddressSanitizer|UndefinedBehaviorSanitizer): (.+)",
        content
    )
    frame = re.search(r"^\s*#0\s+(.+)$", content, re.M)

    if ubsan:
        signature = "UBSAN: " + ubsan.group(1).strip()
    elif asan:
        signature = "ASAN: " + asan.group(1).strip()
    elif "DEADLYSIGNAL" in content:
        signature = "ASAN: DEADLYSIGNAL (no detailed report)"
    else:
        signature = "NO_SANITIZER_SIGNATURE"

    location = ""
    loc = re.search(
        r"(/workspace/[^:\n]+:\d+:\d+)", content
    )
    if loc:
        location = loc.group(1)

    key = (version, signature, location)
    record = {
        "log": name,
        "signature": signature,
        "location": location,
        "summary": summary.group(1).strip() if summary else "",
        "frame0": frame.group(1).strip() if frame else "",
        "timeout": "exit=124" in content,
    }
    groups[key].append(record)

out_csv = ROOT / "crash_groups.csv"
out_md = ROOT / "crash_groups.md"

with out_csv.open("w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow([
        "version", "group_id", "crash_count", "signature",
        "location", "representative_log", "top_frame"
    ])
    for i, (key, records) in enumerate(sorted(groups.items()), 1):
        version, signature, location = key
        sample = records[0]
        writer.writerow([
            version, f"G{i:03}", len(records), signature,
            location, sample["log"], sample["frame0"]
        ])

with out_md.open("w") as f:
    f.write("# AFL skip_scanlines – ASan crash groups\n\n")
    f.write(f"- Logs analyzed: {sum(map(len, groups.values()))}\n")
    f.write(f"- Distinct groups: {len(groups)}\n")
    f.write("- Grouping: version + sanitizer signature + source location\n")
    f.write("- CVE mapping is intentionally not guessed automatically.\n\n")

    for i, (key, records) in enumerate(sorted(groups.items()), 1):
        version, signature, location = key
        sample = records[0]
        f.write(f"## G{i:03} — {version} — {len(records)} crash(es)\n\n")
        f.write(f"- Signature: `{signature}`\n")
        f.write(f"- Location: `{location or 'not identified'}`\n")
        f.write(f"- Representative: `{sample['log']}`\n")
        if sample["frame0"]:
            f.write(f"- Top frame: `{sample['frame0']}`\n")
        f.write(f"- Logs with timeout indication: "
                f"{sum(r['timeout'] for r in records)}\n\n")

print(f"Analyzed logs: {sum(map(len, groups.values()))}")
print(f"Distinct groups: {len(groups)}")
print(f"CSV: {out_csv}")
print(f"Report: {out_md}")
print("\nGroup counts:")
for (version, signature, location), records in sorted(groups.items()):
    print(f"{version}: {len(records):4} | {signature} | {location}")
