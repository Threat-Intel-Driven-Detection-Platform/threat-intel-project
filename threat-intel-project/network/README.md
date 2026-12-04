# Network module

## Runtime pipeline

- `conn_parser.py` and `dns_parser.py`: parse the core Zeek connection and DNS logs.
- `extract_network_indicators.py`: builds unique network indicators from parsed data.
- `ioc_matcher.py`: legacy matcher used by the Week 1/2 pipeline and its regression suite.
- `zeek_detection_engine.py`: Week 4 Person 2 matcher for conn, DNS, HTTP, and files logs, with evidence-preserving outputs.
- `data_quality.py`: checks parsed network JSON quality.

The Week 2 runner invokes the two parsers and `ioc_matcher.py`. The Week 4 engine is
run separately so its output cannot overwrite the legacy detections.

## Week 4 outputs

From the repository root:

```powershell
python network/zeek_detection_engine.py
```

This writes `results/detections_person2.json`,
`results/ioc_coverage_person2.json`, and
`results/derived_observable_context_person2.json`.

Original IOC detections are separate from URL-derived host/IP context. Missing
`http.log` or `files.log` makes URL or hash IOCs unsupported for that run; it does
not count them as unmatched.

## Validation

The tests are in the top-level `tests/` directory. Run them from the repository root:

```powershell
python -m unittest discover -s tests -p "test_person2_engine.py" -v
python tests/run_person2_validation.py
python tests/run_person2_ioc_aligned_validation.py
```

`run_person2_validation.py` uses the existing labelled synthetic network fixtures.
`run_person2_ioc_aligned_validation.py` selects real IOC values from the local database
and generates clearly labelled Zeek fixture logs in a test-only directory. It sends no
network traffic and never changes the official detections.

For the full task handover and interpretation, see `docs/PERSON2_README.md`.
