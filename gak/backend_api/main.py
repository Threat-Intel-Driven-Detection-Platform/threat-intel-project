import json
import os
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

ROOT = Path(__file__).resolve().parents[1]
PROJECT = Path(os.getenv("THREAT_INTEL_PROJECT", ROOT.parent / "threat-intel-project")).resolve()
DB_PATH = Path(os.getenv("THREAT_INTEL_DB", PROJECT / "data" / "threat_intel.db")).resolve()
DATA_PATH = Path(os.getenv("GAK_DATA_JSON", ROOT / "src" / "data.json")).resolve()

app = FastAPI(title="GAK Threat Intelligence API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("GAK_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

from .workspace import router as workspace_router
from .pcap import router as pcap_router
app.include_router(workspace_router)
app.include_router(pcap_router)

def load_data():
    if not DATA_PATH.exists():
        raise HTTPException(503, f"Data snapshot not found: {DATA_PATH}. Run the data build script.")
    try:
        return json.loads(DATA_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(500, f"Could not read data snapshot: {exc}")

def db_connection():
    if not DB_PATH.exists():
        raise HTTPException(503, f"SQLite database not found: {DB_PATH}. Set THREAT_INTEL_DB.")
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    return con

@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "snapshot_available": DATA_PATH.exists(),
        "database_available": DB_PATH.exists(),
        "database_path": str(DB_PATH),
        "snapshot_path": str(DATA_PATH),
    }

@app.get("/api/data")
def all_data():
    """Current generated run snapshot used by the dashboard."""
    return load_data()

@app.get("/api/overview")
def overview():
    d = load_data()
    c = d.get("cov", {})
    return {
        "dataset": c.get("dataset"),
        "detection_events": c.get("detection_events", len(d.get("ev", []))),
        "unique_matched_iocs": c.get("unique_matched_iocs", len(d.get("iocs", []))),
        "coverage": c.get("coverage", {}),
        "log_records": c.get("log_records", {}),
        "snapshot_generated_from": str(DATA_PATH),
    }

@app.get("/api/detections")
def detections(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    q: str = "",
    priority: str = "",
    state: str = "",
):
    d = load_data()
    ips, states = d.get("ips", []), d.get("states", [])
    t0 = d.get("t0", 0)
    rows = []
    for i, e in enumerate(d.get("ev", [])):
        # packed event: t, src-index, dst-index, src-port, dst-port, state-index,
        # matched-field-direction, score, matched IOC index, orig-bytes, resp-bytes
        if len(e) < 11:
            continue
        t, si, di, sp, dp, sti, direction, score, ii, ob, rb = e
        ioc = ips[ii] if isinstance(ii, int) and ii < len(ips) else ""
        src = ips[si] if isinstance(si, int) and si < len(ips) else ""
        dst = ips[di] if isinstance(di, int) and di < len(ips) else ""
        st = states[sti] if isinstance(sti, int) and sti < len(states) else str(sti)
        level = "Critical" if score >= 75 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"
        row = {"id": i, "timestamp": t0 + t, "ioc": ioc, "src_ip": src, "dst_ip": dst,
               "src_port": sp, "dst_port": dp, "state": st, "score": score, "priority": level,
               "matched_field_direction": direction, "orig_bytes": ob, "resp_bytes": rb}
        hay = " ".join(map(str, row.values())).lower()
        if q and q.lower() not in hay: continue
        if priority and level.lower() != priority.lower(): continue
        if state and st.lower() != state.lower(): continue
        rows.append(row)
    total = len(rows)
    start = (page - 1) * page_size
    return {"page": page, "page_size": page_size, "total": total, "items": rows[start:start + page_size]}

@app.get("/api/iocs")
def iocs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    q: str = "",
    ioc_type: str = "",
    source: str = "",
):
    """Full IOC inventory from SQLite, not just IOCs matched in the selected PCAP."""
    try:
        with db_connection() as con:
            where, params = [], []
            if q:
                where.append("(ioc LIKE ? OR threat_type LIKE ? OR malware LIKE ? OR tags LIKE ?)")
                params.extend([f"%{q}%"] * 4)
            if ioc_type:
                where.append("ioc_type = ?"); params.append(ioc_type)
            if source:
                where.append("source = ?"); params.append(source)
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = con.execute("SELECT COUNT(*) FROM iocs" + clause, params).fetchone()[0]
            rows = con.execute(
                "SELECT id, ioc, ioc_type, source, threat_type, malware, confidence, first_seen, last_seen, reporter, tags "
                "FROM iocs" + clause + " ORDER BY confidence DESC, last_seen DESC LIMIT ? OFFSET ?",
                params + [page_size, (page - 1) * page_size],
            ).fetchall()
            types = [r[0] for r in con.execute("SELECT DISTINCT ioc_type FROM iocs ORDER BY ioc_type")]
            sources = [r[0] for r in con.execute("SELECT DISTINCT source FROM iocs ORDER BY source")]
            return {"page": page, "page_size": page_size, "total": total,
                    "items": [dict(r) for r in rows], "filters": {"types": types, "sources": sources}}
    except sqlite3.Error as exc:
        raise HTTPException(500, f"SQLite query failed: {exc}")

@app.get("/api/mitre")
def mitre():
    data = load_data()
    mapping = data.get("mitre")
    if not isinstance(mapping, dict):
        raise HTTPException(503, "MITRE mapping is missing from the generated data snapshot.")
    # Keep the exact mapping counts from the generated evidence; do not infer
    # confirmed ATT&CK techniques from IOC matches or scanning candidates.
    return {
        **mapping,
        "data_source": "generated_snapshot",
        "dataset": data.get("cov", {}).get("dataset"),
        "detection_events": data.get("cov", {}).get("detection_events", len(data.get("ev", []))),
        "wazuh_alerts": mapping.get("total", 0),
    }

@app.get("/api/wazuh")
def wazuh():
    return load_data().get("wazuh", {})

@app.get("/api/investigations")
def investigations():
    return load_data().get("inv", [])
