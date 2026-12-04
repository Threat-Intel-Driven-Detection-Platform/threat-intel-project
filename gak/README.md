# GAK — Threat Intelligence Dashboard

React + Vite frontend with a Python FastAPI adapter for the existing Threat Intelligence project. The existing Python engine and Streamlit `app.py` are not replaced.

## Requirements
- Node.js 18+
- Python 3.10+
- Existing Threat Intelligence project and its SQLite database (`data/threat_intel.db`)

## 1. Point GAK at your existing project

PowerShell (run from this `gak` folder):

```powershell
$env:THREAT_INTEL_PROJECT = "C:\Users\bakrn\Downloads\threat-intel-project\threat-intel-project"
$env:THREAT_INTEL_DB = "$env:THREAT_INTEL_PROJECT\data\threat_intel.db"
```

The API uses these environment variables. If omitted, it looks for a sibling `threat-intel-project` folder.

## 2. Install dependencies

```powershell
npm install
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r backend_api\requirements.txt
```

## 3. Build/refresh the dashboard snapshot

Run this from the `gak` folder, using the actual project path:

```powershell
py scripts\build_data.py --project "$env:THREAT_INTEL_PROJECT"
```

The builder reads the selected run's detections/coverage and the project's investigation, MITRE and Wazuh evidence files. It reports the exact missing file if a required source is absent. The static snapshot is a view of one selected run; it does not merge synthetic and real datasets.

## 4. Start the application

Open two PowerShell terminals in the `gak` folder.

Terminal 1 — API:
```powershell
.\.venv\Scripts\Activate.ps1
$env:THREAT_INTEL_PROJECT = "C:\Users\bakrn\Downloads\threat-intel-project\threat-intel-project"
py -m uvicorn backend_api.main:app --reload --host 127.0.0.1 --port 8000
```

Terminal 2 — frontend:
```powershell
npm run dev
```

Open http://localhost:5173. API health check: http://127.0.0.1:8000/api/health

## What is dynamic vs snapshot-based?

- Full IOC Intelligence queries the complete SQLite `iocs` table with search, type/source filters and pagination.
- Overview, detections, MITRE, Wazuh and investigations use the generated `src/data.json` snapshot. Refresh it after rerunning the Python pipeline.
- Wazuh evidence is the project's exported evidence, not a live Wazuh Manager API connection.
- MITRE candidate mappings remain candidates; an IOC match alone does not confirm an ATT&CK technique.
- Synthetic validation remains separate from real PCAP detections.

## Troubleshooting
- API says database unavailable: verify `THREAT_INTEL_DB` points to `data\threat_intel.db`.
- API says snapshot unavailable: run the builder command above.
- Builder reports a missing source file: check the printed exact path; do not create fake/empty evidence to bypass it.
- Port 8000 busy: stop the other process or run uvicorn on another port and update the Vite proxy.


## MITRE page and evidence semantics (integration update)

- The MITRE page now requests `/api/mitre` when it loads. If the API is unavailable,
  it displays the bundled `src/data.json` snapshot and a visible fallback warning.
- MITRE totals are read from the generated mapping, not hardcoded in the React page.
- `confirmed techniques` remains zero under the current project mapping policy:
  IOC matches and multi-port scanning candidates alone do not confirm ATT&CK behaviour.
- `alerts associated with T1595` is a count of Wazuh alerts associated by the mapping,
  not a count of confirmed attacks.
- Wazuh validation is explicitly labelled as exported/offline evidence. This dashboard
  does not make a live query to a Wazuh Manager.

### Refreshing the dashboard data

From the GAK folder, with `THREAT_INTEL_PROJECT` pointing to the project folder:

```powershell
py scripts\build_data.py --project "$env:THREAT_INTEL_PROJECT"
```

Then restart the API if needed. Check `http://127.0.0.1:8000/api/health` and
`http://127.0.0.1:8000/api/mitre`. The React development server proxies `/api`
requests to port 8000.


## Workspace dataset path fix

The Workspace API now resolves `THREAT_INTEL_PROJECT` dynamically for each request
instead of relying only on a module-import-time path. This avoids stale path values
when the API is restarted/reloaded and makes Windows path diagnostics explicit.

New diagnostic endpoint:
- `GET /api/ws/diagnostics`: shows the resolved project root, SQLite path, and
  absolute path/existence/size for every configured dataset.

The dataset endpoints also include `absolute_path`:
- `GET /api/ws/datasets`
- `GET /api/ws/dataset/{key}`

No evidence files are copied, moved, merged, or modified. Dataset sources remain
separate. The API is read-only.


## Upload and analyze a new PCAP

The Home page includes **Analyze a new PCAP**. The upload adapter:

1. Accepts `.pcap`, `.pcapng`, and `.cap` files (500 MB default limit).
2. Saves each capture separately under `results/gak_pcap_uploads/<upload_id>/`.
3. Runs Zeek against the uploaded capture and reads its JSON `conn.log`, `dns.log`, and `http.log` output.
4. Matches source and destination IP addresses against IP-type indicators in the existing SQLite `iocs` table.
5. Saves a JSON result for the capture and shows matching evidence in the dashboard.

### Additional requirements

- Zeek must be installed and callable by the same operating-system process running FastAPI.
- If Zeek is not on PATH, set `ZEEK_BIN` to the full path of the Zeek executable before starting FastAPI.
- The API dependency `python-multipart` is included in `backend_api/requirements.txt`; reinstall requirements after updating.

PowerShell, from the `gak` directory:

```powershell
py -m pip install -r backend_api\requirements.txt
$env:THREAT_INTEL_PROJECT = "C:\Users\bakrn\Downloads\New folder (2)\threat-intel-project"
$env:THREAT_INTEL_DB = "$env:THREAT_INTEL_PROJECT\data\threat_intel.db"
py -m uvicorn backend_api.main:app --reload --host 127.0.0.1 --port 8000
```

Then run the React frontend in a second terminal:

```powershell
npm run dev
```

### Current scope and important limitations

- The first upload adapter extracts Zeek connection, DNS and HTTP logs, but currently performs exact matching of IPv4/IPv6 source and destination addresses against IP-type IOCs only.
- It does not yet match domains, URLs, hashes, or derived observables.
- It does not yet invoke the existing project's risk-scoring, MITRE enrichment, investigation creation, or Wazuh alerting pipeline. New matches are explicitly marked **Unscored**; no score is fabricated.
- Existing datasets and evidence are not overwritten. Each upload gets its own result directory.
- A successful Zeek parse with zero matches does not mean the capture is benign.
