# GAK parity update - install

Copy these files over your gak project (same paths):

  src/App.jsx          (replace)
  src/Pages2.jsx       (replace)
  src/main.jsx         (replace)
  src/Workspace.jsx    (new)
  src/wsui.jsx         (new)
  src/ws.css           (new)
  backend_api/main.py        (replace)
  backend_api/workspace.py   (new)

No new npm or pip packages are needed.

Run (PowerShell, from the gak folder):

  $env:THREAT_INTEL_PROJECT = "C:\path\to\threat-intel-project"
  .\.venv\Scripts\Activate.ps1
  py -m uvicorn backend_api.main:app --reload --host 127.0.0.1 --port 8000

  # second terminal
  npm run dev

Check: http://127.0.0.1:8000/api/ws/datasets  then open http://localhost:5173


## Dataset path verification (important)

Before opening the React dashboard, verify that the API sees the same project folder:

```powershell
$env:THREAT_INTEL_PROJECT = "C:\Users\bakrn\Downloads\New folder (2)\threat-intel-project"
$env:THREAT_INTEL_DB = "$env:THREAT_INTEL_PROJECT\data\threat_intel.db"
py -m uvicorn backend_api.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/api/ws/diagnostics`.
For `ganna`, `exists` must be `true` and its absolute path must end with
`results\\zeek-real-test\\pcap_ganna\\scored_detections.json`.

The API now resolves `THREAT_INTEL_PROJECT` at request time and returns absolute
dataset paths in `/api/ws/datasets` and `/api/ws/dataset/{key}`. It remains read-only.


## PCAP upload feature

Install the added API dependency:

```powershell
py -m pip install -r backend_api\requirements.txt
```

### Zeek on Windows through WSL 2 (Ubuntu 24.04)

If Zeek is installed in WSL at `/opt/zeek/bin/zeek`, the backend detects `wsl.exe`
automatically when no native `zeek`/`zeek.exe` is available. The default distro is
`Ubuntu-24.04`. You can override these values before starting FastAPI:

```powershell
$env:GAK_WSL_DISTRO = "Ubuntu-24.04"
$env:GAK_WSL_ZEEK_BIN = "/opt/zeek/bin/zeek"
```

Verify Windows can call Zeek:

```powershell
wsl -d Ubuntu-24.04 -- /opt/zeek/bin/zeek --version
```

Restart FastAPI, then use **Analyze a new PCAP** on the GAK Home page. The backend
converts Windows upload/log paths with `wslpath`, runs Zeek inside WSL, and reads the
JSON logs from the same Windows-mounted project directory.

Captures and results are stored separately under
`results/gak_pcap_uploads/<upload_id>/`; existing datasets are not overwritten.
The adapter performs exact IP IOC matching only. It deliberately does not invent a
risk score or claim that the existing risk-scoring/MITRE/Wazuh pipelines ran.
