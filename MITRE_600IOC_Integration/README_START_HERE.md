# MITRE ATT&CK integration with FINAL 600 matched IOCs

**Purpose:** Join the **existing** 15,431 scored detections and their **600 unique matched IOC records/values** with **15,426 exported Wazuh alerts**, and screen behavior for evidence-linked MITRE ATT&CK candidate techniques. **No fabricated confirmation.** This package does NOT replace the IOC matching engine, Risk Scoring, Wazuh rules, or static Week 3/Week 4 mappings.

## Files to give teammates

- `code/mitre_multi_matcher.py` — standalone behavior screening (six candidate technique rule families)
- `code/run_final_integration.py` — automatically runs screener and joins by `match_id` against scored detections, writes traceable event links
- `code/install_gak_optional.py` — **optional** frontend/backend patch with backups; inspect and test before using
- `code/test_matcher.py` and `tests/test_integration.py` — unit tests
- `examples/` — **real run summaries**, NOT PCAP captures or source evidence; 10-minute and 24-hour profiles
- `docs/Team_Runbook.docx` and `docs/Team_Runbook.pdf` — full reproducible guide

**Input files are intentionally NOT bundled:** obtain both from the team's FINAL project folder. These are substantial internal evidence files and must remain matched to the correct snapshot.

## Windows PowerShell — step-by-step

Extract ZIP to `K:\Wazuh-Project\FINAL\MITRE_600IOC_Integration` (or adjust path).

```powershell
cd "K:\Wazuh-Project\FINAL\MITRE_600IOC_Integration"
py code\test_matcher.py
py -m unittest discover -s tests -p "test_integration.py" -v

py code\run_final_integration.py `
  --project "K:\Wazuh-Project\FINAL\threat-intel-project" `
  --out-dir "K:\Wazuh-Project\FINAL\threat-intel-project\results\mitre_dynamic\run_10min" `
  --window-seconds 600 `
  --internal-cidr "10.0.0.0/8" `
  --internal-cidr "172.16.0.0/12" `
  --internal-cidr "192.168.0.0/16"
```

Run with `--window-seconds 86400` and `--out-dir ...\run_24h` for **separate exploratory** 24-hour screening. Do not reuse existing nonempty output directory.

**For frontend display** (manual, reversible):

```powershell
$project = "K:\Wazuh-Project\FINAL\threat-intel-project"
Copy-Item "$project\results\mitre_dynamic\run_10min\dynamic_mitre.json" "$project\results\mitre_dynamic\latest.json"
# Only after reviewing code and backing up project; optional patch:
py code\install_gak_optional.py --gak "K:\Wazuh-Project\FINAL\gak"
```

If latest.json already exists, **backup it before copying**. Patching only changes the **Workspace** MITRE display; it does not automatically run MITRE during new PCAP uploads. Restart FastAPI, run `npm run build` in `FINAL\gak`, restart Vite if necessary, then verify `/api/ws/mitre` contains `dynamic` and compare to result files. `/api/mitre` is a different generated snapshot endpoint; keep its numbers separate.

## Verified reproduction from supplied `SUBMISSION.zip` snapshot

| Input or output | 10-minute run | 24-hour exploratory run |
|---|---:|---:|
| Scored detections | 15,431 | 15,431 |
| Distinct original IOC records/values | 600 | 600 |
| Wazuh alerts (unique `match_id`) | 15,426 | 15,426 |
| Detections not found in Wazuh | 5 | 5 |
| Candidate techniques | T1595 | T1595; T1595.001 |
| Candidate groups | 7 | 72 (70 T1595 + 2 T1595.001) |
| Unique candidate-linked alerts | 159 | 6,562 |
| Confirmed ATT&CK techniques | 0 | 0 |

**Do not compare directly with legacy 83 T1595 groups / 11,738 alerts**: that static mapping did not enforce the same time window. **600 unique IOC values is not 600 techniques.** Each technique match requires behavioral evidence. Even when scanning patterns are evident, these tests do not confirm attacker intent. The remaining 5 detection events require a separate Wazuh ingestion audit.

## For a newly uploaded PCAP

First run Zeek, the team's original Person 2 matching engine, risk scoring, and produce **matching, event-linked Wazuh JSONL** with valid event timestamps/IDs. Then pass the corresponding newly generated scored detection JSON and Wazuh JSONL using `--detections` and `--alerts`. **Never claim the archived 15,426 alerts came from a newly uploaded PCAP**. The current PCAP upload adapter that only matches IPs and returns `Unscored` is NOT the full pipeline. A new-PCAP automatic hook is not included here.

## Evidence quality & rules

T1595 (multi-port external scanning), T1595.001 (multiple hosts in /24), T1046 (internal service discovery, trusted CIDRs required), T1071.001 and T1071.004 (periodic HTTP/DNS plus independent C2 label), and T1105 (HTTP file transfer metadata) are *candidates only*. These heuristics are not official MITRE thresholds. A source/domain IOC match alone cannot establish malicious technique use. Current code deliberately returns zero confirmed techniques; a verified confirmation decision requires an additional, explicitly designed evidence and analyst-review workflow.
