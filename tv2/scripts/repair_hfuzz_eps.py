import csv
import fcntl
import os
import re
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

CSV = Path("tv2/results/coverage/api_coverage.csv")
LOCK = Path(str(CSV) + ".lock")

CONTAINERS = {
    "tjloadimage": "cad6bcffa27b",
    "skip_scanlines": "e5666860e586",
}

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SPEED = re.compile(
    r"^(\S+).*Speed\s*:\s*\d+/sec\s+\[avg:\s*(\d+)\]"
)


def docker(args):
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True
    )
    return result.stdout + result.stderr


def started_at(cid):
    value = docker(["inspect", "-f", "{{.State.StartedAt}}", cid]).strip()
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def get_hourly_checkpoints(cid):
    start = started_at(cid)
    output = docker(["logs", "--timestamps", cid])
    output = ANSI.sub("", output).replace("\r", "\n")

    checkpoints = {}
    for line in output.splitlines():
        match = SPEED.search(line)
        if not match:
            continue

        try:
            ts = datetime.fromisoformat(
                match.group(1).replace("Z", "+00:00")
            )
            elapsed = (ts - start).total_seconds()
            hour = int(elapsed // 3600)

            if hour >= 1 and hour not in checkpoints:
                checkpoints[hour] = int(match.group(2))
        except ValueError:
            continue

    return checkpoints


def update_csv():
    if not CSV.exists():
        return

    updates = {}
    for target, cid in CONTAINERS.items():
        for hour, avg in get_hourly_checkpoints(cid).items():
            updates[(hour, target)] = avg

    if not updates:
        return

    with open(LOCK, "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)

        with CSV.open(newline="") as f:
            reader = csv.DictReader(f)
            fields = reader.fieldnames
            rows = list(reader)

        changed = []
        for row in rows:
            if row["tool"] != "hfuzz":
                continue

            key = (int(row["time_hour"]), row["target"])
            value = updates.get(key)

            # Chỉ điền dòng chưa có số liệu; không ghi đè giờ đã chốt.
            if value is not None and row["execs_per_sec"] in ("", "0"):
                row["execs_per_sec"] = str(value)
                changed.append((key, value))

        if changed:
            fd, tmp = tempfile.mkstemp(
                dir=CSV.parent, prefix="api_coverage_"
            )
            with os.fdopen(fd, "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)

            os.replace(tmp, CSV)

            for (hour, target), value in changed:
                print(
                    f"[UPDATED] hour={hour} target={target} "
                    f"execs_per_sec={value}",
                    flush=True
                )

        fcntl.flock(lock, fcntl.LOCK_UN)


print("[START] Honggfuzz CSV monitor running.", flush=True)

while True:
    try:
        update_csv()
    except Exception as e:
        print(f"[WARN] {e}", flush=True)

    states = [
        docker(["inspect", "-f", "{{.State.Running}}", cid]).strip()
        for cid in CONTAINERS.values()
    ]

    if all(state == "false" for state in states):
        try:
            update_csv()
        except Exception as e:
            print(f"[WARN] final update: {e}", flush=True)
        print("[STOP] Both Honggfuzz campaigns finished.", flush=True)
        break

    time.sleep(10)
