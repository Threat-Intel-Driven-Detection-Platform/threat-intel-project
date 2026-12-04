import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

parser = argparse.ArgumentParser(
    description="Convert IOC detection JSON into JSONL"
)

parser.add_argument(
    "--input",
    type=Path,
    default=ROOT / "wazuh/samples/synthetic_detections.json"
)

parser.add_argument(
    "--output",
    type=Path,
    default=ROOT / "wazuh/samples/detections.jsonl"
)

args = parser.parse_args()

with args.input.open(encoding="utf-8") as f:
    detections = json.load(f)

if not isinstance(detections, list):
    raise ValueError("Expected a JSON array")

if not all(isinstance(d, dict) for d in detections):
    raise ValueError("Expected JSON objects")

args.output.parent.mkdir(parents=True, exist_ok=True)

with args.output.open("w", encoding="utf-8") as f:
    for detection in detections:
        f.write(json.dumps(detection, ensure_ascii=False) + "\n")

print("Converted:", len(detections))
print("Output:", args.output)

if detections:
    print("Available fields:", sorted(detections[0]))
    print("Records with match_id:", sum(bool(d.get("match_id")) for d in detections))
