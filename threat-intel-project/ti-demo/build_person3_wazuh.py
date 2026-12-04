import json
from pathlib import Path

source = Path("ti-demo/person3-mitre-week4.json")
output = Path("ti-demo/person3-week4-wazuh-events.jsonl")

detections = json.loads(
    source.read_text(encoding="utf-8-sig")
)

assert isinstance(detections, list)

events = []

for detection in detections:
    review = detection["mitre_review"]
    confidence = detection.get("confidence")

    event = {
        "match_id": detection["match_id"],
        "indicator": detection["ioc_value"],
        "indicator_type": detection.get("ioc_type"),
        "source": detection.get("source"),
        "threat_type": detection.get("threat_type"),
        "match_type": detection.get("match_type"),
        "evidence_source": detection.get("evidence_log"),
        "zeek_uid": detection.get("uid"),
        "event_time": detection.get("timestamp"),
        "risk_score": detection.get("risk_score"),
        "risk_level": detection.get("risk_level"),
        "confidence_status": detection[
            "threat_intelligence_confidence"
        ]["status"],
        "evidence_strength": detection[
            "network_evidence_strength"
        ]["strength"],
        "mitre_status": review["mapping_status"],
        "dataset_label": "SYNTHETIC_WEEK4_VALIDATION",
        "analyst_reason": detection[
            "analyst_explanation"
        ]["why_flagged"],
        "analyst_unconfirmed": detection[
            "analyst_explanation"
        ]["unconfirmed"]
    }

    if confidence is not None:
        event["confidence"] = confidence

    event = {
        key: value
        for key, value in event.items()
        if value is not None
    }

    events.append(event)

with output.open("w", encoding="utf-8") as f:
    for event in events:
        f.write(
            json.dumps(event, ensure_ascii=False) + "\n"
        )

print("=== WEEK 4 WAZUH ADAPTER ===")
print("Input detections:", len(detections))
print("Generated JSONL events:", len(events))
print("Output:", output)

for event in events:
    print(
        event["match_id"],
        event["indicator"],
        event["match_type"],
        event["risk_score"],
        event["mitre_status"]
    )
