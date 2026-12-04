# Person 2 — Zeek Network Analysis & IOC Detection

## Scope

network/zeek_detection_engine.py is the Person 2 entry point. It reads Person 1's
SQLite iocs and derived_observables tables, parses available Zeek conn.log, dns.log,
http.log, and files.log files, and writes detections_person2.json,
ioc_coverage_person2.json, and derived_observable_context_person2.json under results.

It distinguishes original feed IOCs from derived URL observables, retains source and
IOC references plus Zeek evidence, and never labels a host-only URL observation as
a full URL match. Ports match only with their IP. Hash IOCs are tested only against
hashes in files.log; missing hash evidence is unsupported, not a negative match.
The detections file contains original-IOC findings only. URL-derived host/IP overlaps
go to the separate context file and are explicitly not detections.

## Run

From the project root:

~~~powershell
python network/zeek_detection_engine.py
~~~

Alternative paths:

~~~powershell
python network/zeek_detection_engine.py --db data/threat_intel.db --zeek-dir zeek/logs --output-dir results
~~~

Select logs explicitly (repeat --log):

~~~powershell
python network/zeek_detection_engine.py --db data/threat_intel.db --log zeek/logs/conn.log --log zeek/logs/dns.log --log zeek/logs/http.log
~~~

Run the positive-control validation fixture separately:

~~~powershell
python tests/run_person2_validation.py
~~~

It writes only person2_synthetic_validation.json and person2_synthetic_coverage.json.
Both are labelled SYNTHETIC_VALIDATION and must not be combined with official findings.

For an IOC-aligned positive control using indicator values selected from the local
database, run:

~~~powershell
python tests/run_person2_ioc_aligned_validation.py
~~~

It generates synthetic Zeek logs under tests/fixtures/person2_ioc_aligned and writes
person2_ioc_aligned_validation.json plus person2_ioc_aligned_coverage.json. The script
does not send packets. These are deliberately generated validation records, not evidence
that the selected IOC appeared in the real PCAP.

## Tests

Tests use in-memory synthetic records and do not touch the production database or
output files:

~~~powershell
python -m unittest discover -s tests -p "test_person2_engine.py" -v
~~~

## Interpretation and limits

- checked means the IOC type had the required log and was evaluated. Coverage uses
  unique original IOC records; derived observables are excluded.
- URL IOCs count as matched only with HTTP URL host or full-URL evidence. Derived
  host/IP evidence remains traceable but does not inflate original URL coverage.
- EXACT_FULL_URL requires matching HTTP host and URI path/query. URL_HOST_MATCH is
  host-only context.
- MD5/SHA1/SHA256 matching requires the corresponding files.log hash field. A file
  UID without a hash is not a hash match.
- A network observation alone does not establish compromise. Preserve dataset labels
  (official, case-validation, or synthetic) in reports.
- Unsupported IOCs and missing required logs are separate from unmatched IOCs.

## Person 2 handover

Pass downstream members the output JSON files and this field contract. Detection
records include IOC ID/value/type/source/reference, match type, matched field/value,
timestamp, Zeek UID, evidence log, endpoints, protocol, and connection state where
available. Pass the derived-observable context file separately as contextual evidence.
Coverage includes per-type total/eligible/checked/matched/unmatched/unsupported counts,
context-event counts, log availability, input record counts, and malformed lines.
