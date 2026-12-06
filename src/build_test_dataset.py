import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

import pandas as pd

LOG_YEAR = 2005
WINDOW = timedelta(minutes=5)
ATTACK_THRESHOLD = 10

LINE_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"sshd(?:\(pam_unix\))?\[\d+\]:\s*(?P<message>.*)$"
)

FAILURE_PATTERNS = (
    "authentication failure",
    "check pass; user unknown",
    "failed password",
    "invalid user",
    "illegal user",
)


def extract_user(message):
    for pattern in (r"user=(\S+)", r"for user (\S+)", r"invalid user (\S+)"):
        match = re.search(pattern, message)
        if match:
            return match.group(1)
    return "unknown"


def extract_source_ip(message):
    match = re.search(r"rhost=(\S+)", message)
    if match and match.group(1) not in ("", "unknown"):
        return match.group(1)
    return "unknown"


def is_failure(message):
    text = message.lower()
    return any(pattern in text for pattern in FAILURE_PATTERNS)


def max_events_in_window(timestamps):
    timestamps = sorted(timestamps)
    start = 0
    best = 0
    for end, current in enumerate(timestamps):
        while current - timestamps[start] > WINDOW:
            start += 1
        best = max(best, end - start + 1)
    return best


def parse_log(path):
    records = []
    with open(path, encoding="utf-8", errors="ignore") as file:
        for line in file:
            match = LINE_PATTERN.match(line.strip())
            if not match:
                continue
            timestamp = datetime.strptime(
                f"{LOG_YEAR} {match.group('month')} {match.group('day')} {match.group('time')}",
                "%Y %b %d %H:%M:%S",
            )
            message = match.group("message").strip()
            records.append(
                {
                    "timestamp": timestamp,
                    "message": message,
                    "source_ip": extract_source_ip(message),
                    "user": extract_user(message),
                    "is_failure": 1 if is_failure(message) else 0,
                }
            )
    return records


def label_records(records):
    failures_by_ip = defaultdict(list)
    for record in records:
        if record["is_failure"] and record["source_ip"] != "unknown":
            failures_by_ip[record["source_ip"]].append(record["timestamp"])

    attack_ips = {
        ip
        for ip, timestamps in failures_by_ip.items()
        if max_events_in_window(timestamps) >= ATTACK_THRESHOLD
    }

    for record in records:
        if record["source_ip"] == "unknown":
            record["class"] = 1 if record["is_failure"] else 0
        else:
            record["class"] = 1 if record["source_ip"] in attack_ips else 0
    return records


def save_csv(records, path):
    df = pd.DataFrame(records).rename(columns={"message": "raw_message"})
    df = df[["timestamp", "source_ip", "user", "is_failure", "class", "raw_message"]]
    df.to_csv(path, index=False)


if __name__ == "__main__":
    source = sys.argv[1] if len(sys.argv) > 1 else "Linux.log"
    target = sys.argv[2] if len(sys.argv) > 2 else "data/test_dataset.csv"
    records = label_records(parse_log(source))
    save_csv(records, target)
    print(f"{len(records)} satir {target} dosyasina yazildi.")
