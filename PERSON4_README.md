# SENTINEL — Week 4 | Person 4

**Contributor:** Neama Said  
**Branch:** `Neama-week4`  
**Scope:** Frontend, Pipeline Integration & Security Reporting

## Overview

This contribution extends the existing Streamlit Threat Intelligence Driven Detection Platform into an interactive investigation workflow. Analysts can upload a network capture, run the integrated Zeek, IOC matching and risk-scoring pipeline, inspect evidence, and export an investigation report. Existing team-owned detection and scoring logic is reused rather than rewritten.

## Implemented features

| Component | Contribution |
|---|---|
| Overview | Dataset-specific detection counts, unique IOC counts, risk distributions and threat intelligence source statistics. |
| PCAP Upload | PCAP/PCAPNG upload, basic header and size validation, SHA-256 fingerprint, classification, preparation status and error handling. |
| Automated pipeline | Zeek execution, unified IOC matching, connection evidence preparation, risk scoring and summary generation. |
| IOC Inventory | Original IOC records, sources and types; separate derived observables where available. |
| Detection Alerts | Search, filters, event and unique IOC counts, sources, timestamps, match type, matched field, Zeek evidence, record inspection and CSV export. |
| Detection Coverage | Checked, matched, unmatched, unsupported, invalid and no-telemetry counts; coverage and match rate. |
| Risk Analysis | Risk distribution, investigation priority, score explanations, confidence, available evidence and next steps. |
| MITRE Mapping | Displays available saved mapping information and identifies unavailable or unevaluated mappings. |
| Wazuh Integration | Displays local outputs and saved validation evidence without claiming unverified live ingestion. |
| Dynamic datasets | Completed uploaded captures become selectable in dashboard pages, without replacing original results. |
| Security Reports | Dataset-specific HTML report and complete detection JSON export; HTML can be printed to PDF. |
| File hashing | Explicit MD5, SHA1 and SHA256 analyzers in Zeek to restore file-hash IOC coverage. |

## Architecture

```mermaid
flowchart TD
    A[PCAP Upload] --> B[Capture validation and metadata]
    B --> C[Isolated analysis run]
    C --> D[Zeek via WSL]
    D --> E[JSON logs and file hashes]
    E --> F[Unified IOC Matcher]
    F --> G[Detections and coverage]
    G --> H[Connection evidence and field aliases]
    E --> H
    H --> I[Risk Engine Week 4 v3]
    I --> J[Scored detections and summary]
    J --> K[Dynamic Streamlit views]
    K --> L[HTML report and JSON export]
    J --> M[MITRE and Wazuh status]
```

The status views do not imply that MITRE evaluation or live Wazuh ingestion was performed for every new capture.

## Contribution files

| File | Purpose |
|---|---|
| `app.py` | Updated dashboard, upload interface, analysis controls, dataset integration, visualization and report download. |
| `pipeline_controller.py` | Automated pipeline, capture integrity verification, subprocess execution, progress, execution logs and status management. |
| `file_hashing.zeek` | Enables MD5, SHA1 and SHA256 file analyzers during offline Zeek analysis. |
| `report_generator.py` | Generates a standalone HTML security investigation report with escaped evidence content. |
| `PERSON4_README.md` | Contribution documentation and handover. |

The four implementation files were pushed to `Neama-week4` in commit `9e4ae2f`.

### Team dependencies

The integrated local test environment included:

- `network/unified_ioc_matcher.py`
- `risk_scoring/engine_week4_v3.py`
- `data/threat_intel.db`
- The existing team parser, normalization, MITRE and Wazuh components and required Python dependencies.
- Saved datasets and validation artifacts used by the dashboard, including `results/unified/final-db-test/` and `results/person3-week4/handover/`.

**Integration note:** Only Person 4 implementation files were included in the contribution commit. Some updated team dependencies and datasets existed locally but were not committed to this branch. Obtain or merge the approved Week 4 backend and data dependencies before expecting a fresh checkout to reproduce the integrated environment.

## Setup and usage

### Prerequisites

- Windows, PowerShell, Python, Git and WSL Ubuntu.
- Zeek installed in WSL. Tested with Zeek 8.0.11 at `/opt/zeek/bin/zeek`.
- Streamlit, pandas, Plotly and remaining team backend dependencies.
- Integrated team-owned matcher, risk engine, database and required datasets.
- An authorized PCAP or PCAPNG capture.

From an integrated project checkout:

```powershell
python --version
wsl --exec /opt/zeek/bin/zeek --version

# Install frontend packages if needed
python -m pip install streamlit pandas plotly

# Also install the team's remaining backend dependencies

python -m py_compile app.py pipeline_controller.py report_generator.py
python -m streamlit run app.py
```

Open `http://localhost:8501` or the local URL printed by Streamlit.

The current controller assumes Windows paths mounted under `/mnt/<drive>` in WSL and the Zeek executable location above.

### Analyze a capture

1. Open **PCAP Upload** and select a PCAP or PCAPNG file.
2. Choose the capture classification: Real PCAP, Synthetic Validation, Case Validation or Unclassified Capture.
3. Review capture validation and SHA-256 fingerprint.
4. Click **Prepare Capture**, then **Run Analysis**.
5. Review the summary, detection findings and risk details.
6. Select the completed run in **Detection Dataset** to inspect other dashboard pages.
7. Open **Security Reports** and download the HTML report and complete detection evidence JSON.
8. To save PDF, open the HTML report in a browser and select Print → Save as PDF.

The controller can also run a previously prepared capture from PowerShell:

```powershell
python .\pipeline_controller.py ".\analysis_runs\<run_id>"
```

Replace `<run_id>` with the actual prepared run ID. Prepare a new run to retry a completed or failed execution rather than overwriting old outputs.

### Run isolation and generated artifacts

Every prepared capture receives a separate run directory and metadata including filename, size, SHA-256, classification, run ID and status. The controller verifies capture integrity, records stage logs, and checks that the number of scored records equals the input detection count.

```text
analysis_runs/<run_id>/
├── capture.pcap (or capture.pcapng)
├── metadata.json
├── pipeline_zeek_logs/
│   ├── conn.log
│   ├── dns.log
│   ├── http.log
│   └── files.log
├── pipeline_connections.json
├── zeek_execution.log
├── matcher_execution.log
├── risk_execution.log
└── pipeline_results/
    ├── detections.json
    ├── derived_context.json
    ├── coverage.json
    ├── ti_alerts.json
    ├── risk_input.json
    ├── risk_scored_detections.json
    └── analysis_summary.json
```

Available Zeek logs depend on the capture. Local matcher alert output is not proof of Wazuh Manager ingestion.

## Security investigation report

The HTML report includes:

1. Investigation details and available capture metadata.
2. Executive summary.
3. Analysis methodology.
4. Detection coverage.
5. Detection findings, sources, match types and evidence.
6. Risk assessment and network evidence.
7. MITRE ATT&CK context or evaluation status.
8. Wazuh integration status.
9. Known limitations.
10. Investigation recommendations.

The report displays up to 200 detection rows and five detailed evidence examples, while summary counts describe the entire dataset. Complete detection records can be downloaded separately as JSON. Examples are the first input records, not a guaranteed highest-risk ranking.

## End-to-end validation

The following results are from the recorded local test outputs.

### Synthetic PCAP validation

- Capture: `pcaps/synthetic/synthetic_ioc_match_test.pcap`
- Dashboard run: `SYNTHETIC_VALIDATION_1bfe0749c5d0`
- Status: completed successfully.

| Metric | Observed result |
|---|---:|
| Original IOC records | 143,079 |
| Detection events | 1 |
| Unique matched IOCs | 1 |
| Scored records | 1 |
| Checked IOC records | 104,970 |
| No telemetry | 36,334 |
| Coverage | 73.3651% |

The test matched a URLhaus URL through `EXACT_URL`, using `host+uri` and `http.log` line 1. The matcher returned 75 / High, while Risk Engine v3 returned 0 / Low and unknown network evidence strength. The discrepancy is documented as a backend compatibility limitation. Synthetic results are not evidence of a real-world attack.

### Real PCAP validation and file hashing fix

- Capture: `pcaps/real-test/2026-11-25-seven-days-of-scans-and-probes-and-traffic-hitting-my-web-server.pcap`
- Before fix: `REAL_PCAP_9f5699bc9e49`
- After fix: `REAL_PCAP_56cfa5cb5056`

| Metric | Before | After |
|---|---:|---:|
| Original IOC records | 143,079 | 143,079 |
| Checked IOC records | 104,970 | 141,304 |
| Matched IOC records | 600 | 600 |
| Unmatched checked IOC records | 104,370 | 140,704 |
| No telemetry | 36,334 | 0 |
| Unsupported | 1,769 | 1,769 |
| Invalid | 6 | 6 |
| Detection events | 15,431 | 15,431 |
| Scored records | 15,431 | 15,431 |
| Unique matched IOCs | 600 | 600 |
| Detection coverage | 73.3651% | 98.7594% |
| Match rate | 0.5716% | 0.4246% |

**Coverage improvement: 25.3943 percentage points.**

The initial `files.log` contained 11,933 file records, but no populated MD5, SHA1 or SHA256 fields. Explicit file hashing was enabled and integrated into the pipeline. The final coverage report verified that all 36,334 previously unchecked hash IOC records were now checked and unmatched.

| Hash type | Checked before | Checked after | Matched after |
|---|---:|---:|---:|
| MD5 | 0 | 9,428 | 0 |
| SHA1 | 0 | 8,883 | 0 |
| SHA256 | 0 | 18,023 | 0 |

Detection events and unique matches remained unchanged and agreed with the previously saved final real-PCAP results. Hash telemetry availability does not imply that every transferred file was complete or successfully hashed.

### Final telemetry

| Zeek log | Records |
|---|---:|
| `conn.log` | 284,658 |
| `dns.log` | 409 |
| `http.log` | 12,021 |
| `files.log` | 11,933 |

All 15,431 final detection events were classified as `EXACT_IP`. The matcher also reported 124 derived context associations and five unique context observables, separate from IOC-match counts.

### Coverage definitions

- Coverage = checked original IOC records / total original IOC records × 100.
- Match rate = matched IOC records / checked IOC records × 100.
- Unmatched = checked records for which no match was found.
- No telemetry = records that cannot be evaluated due to unavailable relevant telemetry.
- Unsupported = IOC types not evaluated by the matcher.
- Invalid = rejected invalid records.

The final match rate decreased because the checked population increased, not because matches were lost. Coverage is not detection accuracy or recall.

## Validation summary

| Test | Status |
|---|---|
| PCAP upload and preparation | Passed locally |
| Automated pipeline from PowerShell | Passed locally |
| Automated pipeline from Streamlit | Passed locally |
| Synthetic detection and JSON downloads | Passed locally |
| Dynamic datasets and original result preservation | Passed locally, per user verification |
| Security report export | Completed locally, per user verification |
| Real PCAP end-to-end execution | Passed locally |
| File-hash coverage improvement | Verified from final coverage output |
| Full HTTP risk scoring compatibility | Open backend issue |
| MITRE evaluation for new uploads | Not evaluated |
| Live Wazuh ingestion for new uploads | Not verified |
| Standalone clean-checkout reproduction | Not performed; team dependencies required |

## Known limitations and team handover

- Risk Engine v3 did not recognize the tested `EXACT_URL` / `http.log` evidence as supported. Person 3 should review schema compatibility and scoring support. The frontend does not silently alter scores.
- IOC matches and investigation priority do not establish successful compromise, payload execution or attacker attribution.
- MITRE evaluation has not been performed for new uploaded runs.
- Local Wazuh output does not establish live ingestion or alert generation. Existing Person 3 synthetic validation documented five archived events and five generated alerts; it is separate from the new uploads.
- The final real-PCAP report includes 1,769 unsupported and six invalid IOC records. Unsupported types include CVE, YARA, email, Bitcoin addresses and SSL certificate fingerprints.
- Capture classification is user-supplied. Synthetic and real results must remain separate.
- The application was tested locally, not as a production-hardened multi-user deployment.
- Approved team backend and data dependencies must be integrated before a clean checkout can reproduce the complete local environment.

## Submission evidence

Recommended screenshots and demo evidence:

- Dashboard overview and dataset selection.
- PCAP upload, capture validation and automated analysis.
- Detection findings, coverage and risk assessment.
- Security Reports page and exported report.
- Real-PCAP coverage before and after hashing.
- Final coverage JSON verification.
- Git commit and successful push to `Neama-week4`.
- Demo showing upload → analysis → findings → report export.

Do not commit generated captures, large logs, databases, backups or private investigation evidence indiscriminately. Coordinate dependency integration and any merge into `main` with the team.

## Conclusion

The Person 4 contribution delivers the Streamlit investigation interface, automated PCAP-to-risk workflow, dataset-aware evidence presentation and security report export. Local end-to-end testing reproduced **600 unique matched IOCs**, **15,431 detection events** and restored coverage to **98.7594%** through explicit Zeek file hashing. Remaining risk-engine compatibility, MITRE, Wazuh and integration limitations are documented for handover.
