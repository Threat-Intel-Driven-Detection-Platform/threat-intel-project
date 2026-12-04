
import argparse
import json
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent

URL = "https://lists.blocklist.de/lists/all.txt"

FEED = ROOT / "data/feeds/blocklist_ips.txt"
OUTPUT = ROOT / "data/blocklist_raw.json"

parser = argparse.ArgumentParser()
parser.add_argument("--local", action="store_true")
args = parser.parse_args()

if args.local:
    text = FEED.read_text(encoding="utf-8-sig")
    collected_at = datetime.fromtimestamp(
        FEED.stat().st_mtime, timezone.utc
    ).isoformat()
    timestamp_basis = "local_file_mtime"
else:
    with urlopen(URL, timeout=120) as response:
        text = response.read().decode("utf-8-sig")

    if not text.strip():
        raise RuntimeError("Empty feed")

    FEED.parent.mkdir(parents=True, exist_ok=True)
    FEED.write_text(text, encoding="utf-8")

    collected_at = datetime.now(timezone.utc).isoformat()
    timestamp_basis = "download_time"

records = [
    line.strip()
    for line in text.splitlines()
    if line.strip() and not line.startswith("#")
]

if not records:
    raise RuntimeError("No feed records")

raw = {
    "source": "Blocklist.de",
    "feed_url": URL,
    "collected_at": collected_at,
    "timestamp_basis": timestamp_basis,
    "records": records
}

temp = OUTPUT.with_suffix(".tmp")

temp.write_text(
    json.dumps(raw, indent=2),
    encoding="utf-8"
)

temp.replace(OUTPUT)

print("Source: Blocklist.de")
print("Raw records:", len(records))
print("Saved:", OUTPUT)
