# Person 3 ? Week 4 Handover

## Project
Threat-Intel-Driven Detection Platform

## Scope
Risk Scoring, MITRE ATT&CK Review, Wazuh Integration.

## Dataset
SYNTHETIC_WEEK4_VALIDATION

All five events originate from synthetic validation traffic.
They must not be presented as confirmed real-world attacks.

## Pipeline
Zeek Logs
  -> Person 2 Detection Engine
  -> Person 3 Risk Engine v3
  -> MITRE Review
  -> Wazuh JSONL Adapter
  -> Wazuh Log Collector
  -> Wazuh Rules
  -> Archives and Alerts

## Risk Scoring
Engine: code/engine_week4_v3.py

Output: risk/person3-risk-week4-v3.json

Results:
- Four IP detections: 18 / Low
- One DNS detection: 26 / Medium
- Five detections scored successfully

Risk score represents investigation priority,
not proof of malicious activity.

Threat intelligence confidence, network evidence
strength and investigation priority are separate.

## Evidence Strength
- S0: weak
- S1 without observed bytes: limited
- Connection with observed traffic bytes: stronger
- DNS query: limited
- Missing evidence source: unknown

Observed communication does not prove compromise.

## MITRE ATT&CK
Output: mitre/person3-mitre-week4.json

Reviewed detections: 5
Confirmed techniques: 0
Candidate techniques: 0
Mapping status: not_confirmed

IOC matches alone are insufficient to confirm
MITRE ATT&CK techniques.

## Wazuh Integration
Events: wazuh/person3-week4-wazuh-events.jsonl
Evidence: evidence/person3_wazuh_live_validation.json

Live validation:
- Archives: 5/5 unique match IDs
- Alerts: 5/5 unique match IDs
- Rule 100508: four IP events
- Rule 100505: one DNS event

Rule 100508 is provided in:
wazuh/rules/week4_threat_intel_rules.xml

It depends on the existing Week 3 parent rule 100500.

The DNS rule 100505 is supplied by existing
Week 3 Wazuh configuration.

The week3_reference_rules.xml file is reference-only.
Do not install it alongside existing Week 3 rules.

## Validation
- Evidence strength edge cases: 4/4 PASS
- Final risk validation: 4/4 PASS
- MITRE review validation: 5/5 PASS
- JSONL validation: 5/5 PASS
- Wazuh logtest: IP and DNS PASS
- Live Wazuh ingestion: 5/5 Archives and Alerts

These results apply to the tested synthetic dataset.

## Limitations
1. No confirmed MITRE ATT&CK techniques.
2. Unknown IOC confidence is not fabricated.
3. Duplicate input records are preserved;
   deduplication is not implemented.
4. The five detections do not establish compromise.
5. Rules and results were tested against Wazuh 4.14.10.
6. The Week 4 IP rule is restricted to synthetic
   validation events through dataset_label.
7. The handover contains a validation summary,
   not a complete export of raw Wazuh archives.

## Person 4 Integration Notes
- Preserve match_id for traceability.
- Display risk score and network evidence separately.
- Do not label candidate or unconfirmed techniques
  as confirmed attacks.
- Do not interpret Wazuh rule level as risk score.
- Do not install duplicate Week 3 rule IDs.
- Use the supplied JSONL events for demonstration;
  a production pipeline requires additional validation.

## Original Files
Original Week 3 and source project files
were preserved during handover packaging.
