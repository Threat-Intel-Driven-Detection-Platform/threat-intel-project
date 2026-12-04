import ipaddress
import json
import os
import shutil
import shlex
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel

from .workspace import get_project_root, get_db_path
from .risk_adapter import score_upload, risk_summary
from .mitre_adapter import run_mitre_analysis

router = APIRouter(prefix="/api/pcap", tags=["PCAP"])
MAX_UPLOAD_BYTES = int(os.getenv("GAK_MAX_PCAP_BYTES", str(500 * 1024 * 1024)))
ALLOWED = {".pcap", ".pcapng", ".cap"}

def zeek_runtime():
    """Return a command runner for native Zeek or Zeek installed inside WSL."""
    configured = os.getenv("ZEEK_BIN", "").strip().strip('"')
    found = configured or shutil.which("zeek") or shutil.which("zeek.exe")
    if found:
        return {"mode": "native", "executable": found}

    # Windows-hosted GAK can call the Linux Zeek installation through WSL.
    wsl = shutil.which("wsl.exe") or shutil.which("wsl")
    if os.name == "nt" and wsl:
        distro = os.getenv("GAK_WSL_DISTRO", "Ubuntu-24.04").strip()
        zeek_bin = os.getenv("GAK_WSL_ZEEK_BIN", "/opt/zeek/bin/zeek").strip()
        return {"mode": "wsl", "executable": wsl, "distro": distro, "zeek_bin": zeek_bin}

    raise HTTPException(
        503,
        "Zeek was not found. Install native Zeek, set ZEEK_BIN, or enable WSL and install Zeek in the configured WSL distro.",
    )


def windows_path_to_wsl(wsl_executable, distro, windows_path):
    """Convert a Windows path to its mounted Linux path using wslpath."""
    proc = subprocess.run(
        [wsl_executable, "-d", distro, "--", "wslpath", "-a", "-u", str(windows_path)],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr or proc.stdout or "wslpath returned no path")[-2000:]
        raise HTTPException(500, f"Could not translate the upload path for WSL: {detail}")
    return proc.stdout.strip()


def run_zeek(runtime, capture, log_dir):
    if runtime["mode"] == "native":
        return subprocess.run(
            [runtime["executable"], "-r", str(capture), "-C", "LogAscii::use_json=T"],
            cwd=log_dir, capture_output=True, text=True, timeout=900, check=False,
        )

    distro = runtime["distro"]
    wsl = runtime["executable"]
    capture_linux = windows_path_to_wsl(wsl, distro, capture)
    log_linux = windows_path_to_wsl(wsl, distro, log_dir)
    # Quote paths because user folders commonly contain spaces and parentheses.
    script = (
        f"cd {shlex.quote(log_linux)} && exec {shlex.quote(runtime['zeek_bin'])} "
        f"-r {shlex.quote(capture_linux)} -C LogAscii::use_json=T"
    )
    return subprocess.run(
        [wsl, "-d", distro, "--", "bash", "-lc", script],
        capture_output=True, text=True, timeout=900, check=False,
    )

def load_ioc_ips():
    db = get_db_path()
    if not db.is_file():
        raise HTTPException(503, f"IOC database not found: {db}")
    import sqlite3
    con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "SELECT ioc, ioc_type, source, threat_type, malware, confidence "
            "FROM iocs WHERE lower(ioc_type) IN ('ip','ipv4','ipv6','ip_address')"
        ).fetchall()
    except sqlite3.Error as exc:
        raise HTTPException(500, f"Could not query IOC database: {exc}")
    finally:
        con.close()
    out = {}
    for value, typ, source, threat, malware, confidence in rows:
        try:
            canonical = str(ipaddress.ip_address(str(value).strip()))
        except ValueError:
            continue
        out.setdefault(canonical, []).append({
            "ioc": canonical, "ioc_type": typ, "source": source,
            "threat_type": threat, "malware": malware, "confidence": confidence
        })
    return out

def read_zeek_json(path):
    rows = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                rows.append(item)
    return rows

@router.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED:
        raise HTTPException(415, "Upload a .pcap, .pcapng, or .cap file.")
    runtime = zeek_runtime()
    upload_id = uuid.uuid4().hex[:12]
    project = get_project_root()
    base = project / "results" / "gak_pcap_uploads" / upload_id
    raw_dir = base / "input"
    log_dir = base / "zeek"
    raw_dir.mkdir(parents=True, exist_ok=False)
    log_dir.mkdir(parents=True, exist_ok=True)
    capture = raw_dir / f"capture{suffix}"
    size = 0
    try:
        with capture.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, f"PCAP exceeds the {MAX_UPLOAD_BYTES // (1024*1024)} MB upload limit.")
                out.write(chunk)
    except Exception:
        shutil.rmtree(base, ignore_errors=True)
        raise
    finally:
        await file.close()
    if size == 0:
        shutil.rmtree(base, ignore_errors=True)
        raise HTTPException(400, "The uploaded PCAP file is empty.")

    try:
        proc = run_zeek(runtime, capture, log_dir)
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "Zeek analysis exceeded the 15-minute limit.")
    except OSError as exc:
        raise HTTPException(500, f"Could not start Zeek: {exc}")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "Zeek failed without diagnostic output")[-5000:]
        raise HTTPException(422, f"Zeek could not parse this capture: {detail}")

    conn_rows = read_zeek_json(log_dir / "conn.log")
    dns_rows = read_zeek_json(log_dir / "dns.log")
    http_rows = read_zeek_json(log_dir / "http.log")
    iocs = load_ioc_ips()
    detections = []
    matched_connections = set()
    for row in conn_rows:
        src, dst = row.get("id.orig_h"), row.get("id.resp_h")
        matches = []
        for field, value in (("id.orig_h", src), ("id.resp_h", dst)):
            try:
                canonical = str(ipaddress.ip_address(str(value)))
            except ValueError:
                continue
            for intel in iocs.get(canonical, []):
                matches.append((field, intel))
        for field, intel in matches:
            detections.append({
                "timestamp": row.get("ts"), "uid": row.get("uid"),
                "indicator": intel["ioc"], "ioc_value": intel["ioc"],
                "indicator_type": intel["ioc_type"], "source": intel["source"],
                "threat_type": intel["threat_type"], "malware": intel["malware"],
                "confidence": intel["confidence"], "match_type": "EXACT_IP",
                "matched_field": field, "src_ip": src, "dst_ip": dst,
                "src_port": row.get("id.orig_p"), "dst_port": row.get("id.resp_p"),
                "protocol": row.get("proto"), "conn_state": row.get("conn_state"),
                "orig_bytes": row.get("orig_bytes"), "resp_bytes": row.get("resp_bytes"),
                "risk_score": None, "risk_level": "Unscored",
                "evidence_source": "Zeek conn.log",
            })
            matched_connections.add(row.get("uid") or f"{src}:{row.get('id.orig_p')}->{dst}:{row.get('id.resp_p')}")

    try:
        mitre_result = run_mitre_analysis(
            base, upload_id, conn_rows,
            dns_rows, http_rows, detections
        )
        mitre_status = "completed"
        mitre_error = None
    except Exception as exc:
        mitre_result = None
        mitre_status = "failed"
        mitre_error = str(exc)

    scoring_status = "completed"
    scoring_error = None

    try:
        detections = score_upload(detections, conn_rows)

        (base / "risk_scored_detections.json").write_text(
            json.dumps(detections, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
    except Exception as exc:
        scoring_status = "failed"
        scoring_error = str(exc)

    summary = {
        "mitre": mitre_result,
        "mitre_status": mitre_status,
        "mitre_error": mitre_error,
        "upload_id": upload_id, "filename": Path(file.filename or "capture").name,
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
        "file_size_bytes": size, "zeek_version_command": ("wsl.exe -> /opt/zeek/bin/zeek -r <capture> -C LogAscii::use_json=T" if runtime["mode"] == "wsl" else "zeek -r <capture> -C LogAscii::use_json=T"),
        "zeek_runtime": runtime["mode"],
        "log_records": {"conn": len(conn_rows), "dns": len(dns_rows), "http": len(http_rows)},
        "ioc_database_ip_count": len(iocs), "detection_events": len(detections),
        "unique_matched_iocs": len({d["indicator"] for d in detections}),
        "unique_matched_connections": len(matched_connections),
        "scoring_status": scoring_status,
        "risk_summary": risk_summary(detections),
        "scoring_error": scoring_error,
        "scoring_note": (
            "Risk scoring completed using engine_week4_v3."
            if scoring_status == "completed"
            else "Risk scoring failed: " + str(scoring_error)
        ),
        "detections": detections,
        "zeek_logs_directory": str(log_dir),
        "capture_path": str(capture),
    }
    (base / "upload_result.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    # Do not return local file paths or raw packet data to the browser.
    return {k: v for k, v in summary.items() if k not in {"zeek_logs_directory", "capture_path"}}

@router.get("/{upload_id}")
def get_upload_result(upload_id: str):
    if not upload_id.isalnum() or len(upload_id) != 12:
        raise HTTPException(400, "Invalid upload ID.")
    path = get_project_root() / "results" / "gak_pcap_uploads" / upload_id / "upload_result.json"
    if not path.is_file():
        raise HTTPException(404, "PCAP analysis result not found.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise HTTPException(500, "Stored PCAP result is unreadable.")
    return {k: v for k, v in data.items() if k not in {"zeek_logs_directory", "capture_path"}}
