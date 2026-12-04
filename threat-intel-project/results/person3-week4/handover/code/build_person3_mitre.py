import json
from pathlib import Path

source = Path("ti-demo/person3-risk-week4-v3.json")
output = Path("ti-demo/person3-mitre-week4.json")

detections = json.loads(source.read_text(encoding="utf-8-sig"))

if not isinstance(detections, list):
    raise ValueError("Input must be a list of detections.")

reviews = []

for detection in detections:
    item = dict(detection)

    evidence_log = str(
        item.get("evidence_log") or ""
    ).lower()

    state = str(
        item.get("conn_state") or ""
    ).upper()

    uid = item.get("uid")
    match_type = item.get("match_type", "unknown")

    if evidence_log == "conn.log":
        observed = (
            f"Zeek recorded an endpoint IOC match "
            f"({match_type}), connection state {state or 'unknown'}."
        )

        rationale = (
            "An endpoint IOC match does not independently "
            "establish command-and-control communication, "
            "payload delivery, or another ATT&CK technique."
        )

        required = [
            "Inspect protocol and application-layer traffic.",
            "Review connection direction and transferred bytes.",
            "Correlate with endpoint or behavioral evidence."
        ]

    elif evidence_log == "dns.log":
        observed = (
            f"Zeek recorded a DNS IOC match ({match_type})."
        )

        rationale = (
            "A matching DNS query alone does not establish "
            "DNS tunneling, command-and-control activity, "
            "or another ATT&CK technique."
        )

        required = [
            "Inspect DNS responses and query patterns.",
            "Correlate related network connections.",
            "Identify independent evidence of attacker behavior."
        ]

    else:
        observed = "IOC match reported; evidence is incomplete."

        rationale = (
            "Insufficient telemetry to establish a specific "
            "ATT&CK technique."
        )

        required = [
            "Verify the source log and evidence fields.",
            "Collect behavioral telemetry."
        ]

    item["mitre_review"] = {
        "mapping_status": "not_confirmed",
        "confirmed_techniques": [],
        "candidate_techniques": [],
        "observed_evidence": observed,
        "evidence_log": evidence_log or None,
        "zeek_uid": uid,
        "rationale": rationale,
        "required_evidence": required,
        "limitations": (
            "Synthetic validation traffic; IOC matching "
            "does not prove malicious behavior."
        )
    }

    reviews.append(item)

output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(
    json.dumps(reviews, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("=== WEEK 4 MITRE REVIEW ===")
print("Reviewed detections:", len(reviews))
print("Confirmed techniques:", sum(
    len(x["mitre_review"]["confirmed_techniques"])
    for x in reviews
))
print("Candidate techniques:", sum(
    len(x["mitre_review"]["candidate_techniques"])
    for x in reviews
))
print("Not confirmed:", sum(
    x["mitre_review"]["mapping_status"] == "not_confirmed"
    for x in reviews
))
print("Output:", output)
