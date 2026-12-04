"""
Workspace endpoints: read-only ports of what the old Streamlit GAK_app.py loaded
from the project folder (results/, mitre/, wazuh/ and the SQLite IOC database).
Nothing here writes to the project.
"""
import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException

ROOT = Path(__file__).resolve().parents[1]

def get_project_root() -> Path:
    """Resolve the Threat Intel project at request time, not only at import time."""
    raw = os.getenv("THREAT_INTEL_PROJECT", "").strip().strip('"')
    candidates = []
    if raw:
        candidates.append(Path(raw).expanduser())
    candidates.extend([
        ROOT.parent / "threat-intel-project",
        ROOT.parent / "Threat-Intel-Project",
    ])
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            if resolved.is_dir() and (resolved / "results").is_dir():
                return resolved
        except OSError:
            continue
    # Preserve the explicitly configured path in diagnostics even if it is invalid.
    return Path(raw).expanduser().resolve() if raw else (ROOT.parent / "threat-intel-project").resolve()

def get_db_path() -> Path:
    raw = os.getenv("THREAT_INTEL_DB", "").strip().strip('"')
    return Path(raw).expanduser().resolve() if raw else (get_project_root() / "data" / "threat_intel.db")

PROJECT = get_project_root()
DB_PATH = get_db_path()

router = APIRouter(prefix="/api/ws")

# The four evidence sources are kept separate and never merged (same as the old app).
DATASETS = {
    "production": {
        "name": "Production · official output", "path": "results/detections.json",
        "scored": False, "synthetic": False, "short": "Production",
        "note": "Official Week 2 output. The supplied project currently contains zero real IOC matches in this dataset.",
    },
    "ganna": {
        "name": "PCAP Ganna · scored case", "path": "results/zeek-real-test/pcap_ganna/scored_detections.json",
        "scored": True, "synthetic": False, "short": "PCAP Ganna",
        "note": "15 detections from the supplied PCAP Ganna test, scored and joined to Zeek connection evidence. All matched connections are S0.",
    },
    "synthetic": {
        "name": "Synthetic lab · validation", "path": "results/scored_synthetic_detections.json",
        "scored": True, "synthetic": True, "short": "Synthetic",
        "note": "Synthetic test data used to validate matching and scoring. Do not report these as real incidents.",
    },
    "mta": {
        "name": "MTA case · case validation",
        "path": "results/zeek-real-test/mta-2025-01-22/detections-case-validation.json",
        "scored": False, "synthetic": False, "short": "MTA case",
        "note": "19 case-specific IOC matches retained for validation. Risk scoring is not included in this file.",
    },
}
MITRE_MAPPING_PATH = "mitre/mapping.json"
MITRE_WEEK4_PATH = "mitre/week4_mapping.json"
WAZUH_DIR = "wazuh/evidence/live_integration"
WAZUH_ALERTS_PATH = f"{WAZUH_DIR}/ganna_pcap_wazuh_alerts.jsonl"
WAZUH_ENRICHED_PATH = f"{WAZUH_DIR}/ganna_mitre_enriched_alerts.json"
WAZUH_MANAGER_STATUS_PATH = "wazuh/evidence/manager_status.txt"
WAZUH_ARCHIVED_PATH = "wazuh/evidence/received_events.jsonl"
WAZUH_CONFIG_FILES = [
    ("Log collector snippet", "wazuh/config/localfile_snippet.xml"),
    ("Archives snippet", "wazuh/config/archives_snippet.xml"),
    ("Custom rules", "wazuh/rules/local_rules.xml"),
]
NUMERIC_COLUMNS = ("risk_score", "port", "confidence", "orig_bytes", "resp_bytes")
MISSING_STRINGS = {"", "null", "none", "nan", "n/a"}
MAX_WAZUH_ROWS = 5000


# ----------------------------------------------------------------- helpers ---
def is_missing(v):
    if v is None:
        return True
    if isinstance(v, (list, dict, tuple, set)):
        return len(v) == 0
    if isinstance(v, float) and v != v:
        return True
    return isinstance(v, str) and v.strip().lower() in MISSING_STRINGS


def clean(v):
    return None if is_missing(v) else v


def to_number(v):
    try:
        n = float(v)
    except (TypeError, ValueError):
        return None
    if n != n:
        return None
    return int(n) if n.is_integer() else n


def as_list(v):
    return v if isinstance(v, list) else []


def as_dict(v):
    return v if isinstance(v, dict) else {}


def clean_record(rec: dict) -> dict:
    out = {}
    for k, v in rec.items():
        if k in NUMERIC_COLUMNS:
            out[k] = to_number(v)
        elif k == "risk_score_details":
            out[k] = v if isinstance(v, dict) else None
        else:
            out[k] = clean(v)
    return out


def read_json(rel):
    path = get_project_root() / rel
    if not path.exists():
        return None, "missing"
    try:
        with path.open(encoding="utf-8-sig") as fh:
            return json.load(fh), "ok"
    except json.JSONDecodeError:
        return None, "invalid"
    except OSError:
        return None, "unreadable"


def read_jsonl(rel):
    path = get_project_root() / rel
    if not path.exists():
        return [], 0, "missing"
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return [], 0, "unreadable"
    records, errors = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            errors += 1
            continue
        if isinstance(rec, dict):
            records.append(rec)
        else:
            errors += 1
    return records, errors, "ok"


def read_text(rel):
    path = get_project_root() / rel
    if not path.exists():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def db_rows(sql, params=()):
    db_path = get_db_path()
    if not db_path.exists():
        raise sqlite3.OperationalError(f"IOC database not found: {db_path}")
    con = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    try:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()


# --------------------------------------------------------------- endpoints ---
@router.get("/diagnostics")
def diagnostics():
    project = get_project_root()
    checks = {}
    for key, cfg in DATASETS.items():
        target = (project / cfg["path"]).resolve()
        checks[key] = {
            "relative_path": cfg["path"],
            "absolute_path": str(target),
            "exists": target.is_file(),
            "size_bytes": target.stat().st_size if target.is_file() else None,
        }
    db_path = get_db_path()
    return {
        "project_env": os.getenv("THREAT_INTEL_PROJECT"),
        "project_root": str(project),
        "project_root_exists": project.is_dir(),
        "database_path": str(db_path),
        "database_exists": db_path.is_file(),
        "datasets": checks,
    }

@router.get("/datasets")
def datasets():
    out = []
    for key, cfg in DATASETS.items():
        data, status = read_json(cfg["path"])
        if isinstance(data, dict):
            data = data.get("detections", [])
        target = get_project_root() / cfg["path"]
        out.append({"key": key, **cfg, "status": status,
                    "absolute_path": str(target.resolve()),
                    "count": len(data) if isinstance(data, list) else 0})
    return out


@router.get("/dataset/{key}")
def dataset(key: str):
    cfg = DATASETS.get(key)
    if not cfg:
        raise HTTPException(404, f"Unknown dataset: {key}")
    data, status = read_json(cfg["path"])
    if isinstance(data, dict):
        data = data.get("detections", [])
    records = [clean_record(r) for r in as_list(data) if isinstance(r, dict)] if status == "ok" else []
    target = get_project_root() / cfg["path"]
    return {"cfg": {"key": key, **cfg, "absolute_path": str(target.resolve())},
            "status": status, "records": records,
            "error": None if status == "ok" else f"{status}: {target.resolve()}"}


@router.get("/ioc-summary")
def ioc_summary():
    out = {"total": None, "types": [], "sources": [], "derived": None, "error": None}
    db_path = get_db_path()
    if not db_path.exists():
        out["error"] = f"IOC database not found: {db_path}"
        return out
    try:
        tables = {r["name"] for r in db_rows("SELECT name FROM sqlite_master WHERE type='table'")}
        if "iocs" not in tables:
            out["error"] = "Table 'iocs' was not found in data/threat_intel.db"
            return out
        out["total"] = db_rows("SELECT COUNT(*) AS n FROM iocs")[0]["n"]
        out["types"] = db_rows("SELECT ioc_type, COUNT(*) AS count FROM iocs GROUP BY ioc_type ORDER BY count DESC")
        out["sources"] = db_rows("SELECT source, COUNT(*) AS count FROM iocs GROUP BY source ORDER BY count DESC")
        if "derived_observables" in tables:
            out["derived"] = db_rows("SELECT COUNT(*) AS n FROM derived_observables")[0]["n"]
    except sqlite3.Error as exc:
        out["error"] = str(exc)
    return out


@router.get("/mitre")
def mitre():
    mapping, status = read_json(MITRE_MAPPING_PATH)
    week4, w4_status = read_json(MITRE_WEEK4_PATH)
    w4 = None
    if w4_status == "ok" and isinstance(week4, dict):
        groups = [g for g in as_list(week4.get("groups")) if isinstance(g, dict)]
        groups.sort(key=lambda g: to_number(g.get("alert_count")) or 0, reverse=True)
        w4 = {**{k: v for k, v in week4.items() if k != "groups"},
              "groups_total": len(groups),
              "groups": [{k: v for k, v in g.items() if k != "match_ids"} for g in groups[:25]]}
    return {"status": status, "mapping": mapping if isinstance(mapping, dict) else None, "week4": w4}


@router.get("/wazuh")
def wazuh():
    alerts, parse_errors, alerts_status = read_jsonl(WAZUH_ALERTS_PATH)
    enriched, enriched_status = read_json(WAZUH_ENRICHED_PATH)
    mapping, _ = read_json(MITRE_MAPPING_PATH)
    enriched, mapping = as_dict(enriched), as_dict(mapping)

    reviews = {str(i.get("match_id")): as_dict(i.get("mitre_review"))
               for i in as_list(enriched.get("alerts")) if isinstance(i, dict) and i.get("match_id")}
    confirmed_ids = sorted({str(x) for r in reviews.values() for x in as_list(r.get("confirmed_techniques"))})

    rows = []
    for idx, alert in enumerate(alerts[:MAX_WAZUH_ROWS]):
        data = as_dict(alert.get("data"))
        rule = as_dict(alert.get("rule"))
        mid = "" if is_missing(data.get("match_id")) else str(data.get("match_id"))
        review = as_dict(reviews.get(mid))
        cdata = {k: clean(v) for k, v in data.items()}
        for k in NUMERIC_COLUMNS:
            if cdata.get(k) is not None:
                n = to_number(cdata[k])
                cdata[k] = n if n is not None else cdata[k]
        rows.append({
            "idx": idx, "match_id": mid, "time": alert.get("timestamp", ""),
            "indicator": cdata.get("indicator") or "", "ioc_value": cdata.get("ioc_value") or "",
            "ioc_type": cdata.get("ioc_type") or cdata.get("indicator_type") or "",
            "source": cdata.get("source") or "", "confidence": cdata.get("confidence"),
            "threat_type": cdata.get("threat_type") or "", "match_type": cdata.get("match_type") or "",
            "src_ip": cdata.get("src_ip") or "", "dst_ip": cdata.get("dst_ip") or "",
            "port": cdata.get("port"), "conn_state": cdata.get("conn_state") or "",
            "risk_score": cdata.get("risk_score"), "risk_level": cdata.get("risk_level") or "",
            "rule_id": str(rule.get("id", "")), "alert_level": to_number(rule.get("level")),
            "rule_description": rule.get("description", ""),
            "mitre_review": review.get("mapping_status", "not_reviewed"),
            "confirmed_mitre": ", ".join(str(x) for x in as_list(review.get("confirmed_techniques"))),
            "mitre_reason": review.get("reason", ""),
            "data": cdata,
            "rule": {"id": rule.get("id"), "level": rule.get("level"), "description": rule.get("description"),
                     "groups": sorted(set(str(g) for g in as_list(rule.get("groups")))),
                     "fired_times": rule.get("firedtimes"),
                     "agent": as_dict(alert.get("agent")).get("name"),
                     "manager": as_dict(alert.get("manager")).get("name"),
                     "wazuh_time": alert.get("timestamp"), "location": alert.get("location")},
        })

    files = [("Exported alerts", WAZUH_ALERTS_PATH), ("MITRE enriched alerts", WAZUH_ENRICHED_PATH),
             ("MITRE mapping", MITRE_MAPPING_PATH), ("Manager status snapshot", WAZUH_MANAGER_STATUS_PATH),
             ("Archived events", WAZUH_ARCHIVED_PATH)] + list(WAZUH_CONFIG_FILES)
    evidence = []
    for title, rel in files:
        p = get_project_root() / rel
        ok = p.exists()
        evidence.append({"Evidence": title, "Path": rel, "Status": "Found" if ok else "Missing",
                         "Last modified": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M") if ok else "—"})

    status_text = read_text(WAZUH_MANAGER_STATUS_PATH)
    archived = read_text(WAZUH_ARCHIVED_PATH)
    return {
        "alerts_status": alerts_status, "enriched_status": enriched_status, "parse_errors": parse_errors,
        "total_alerts": len(alerts), "truncated": len(alerts) > MAX_WAZUH_ROWS, "rows": rows,
        "confirmed_ids": confirmed_ids,
        "candidates": [c for c in as_list(mapping.get("candidate_techniques")) if isinstance(c, dict)],
        "mitre_summary": as_dict(mapping.get("summary")),
        "reviewed_groups": [g for g in as_list(mapping.get("detections_reviewed")) if isinstance(g, dict)],
        "evidence": evidence,
        "manager_status": None if status_text is None else {
            "active": next((l.strip() for l in status_text.splitlines() if l.strip().startswith("Active:")), None),
            "text": status_text[:4000]},
        "archived_count": None if archived is None else sum(bool(l.strip()) for l in archived.splitlines()),
        "configs": [{"title": t, "path": r, "text": read_text(r)} for t, r in WAZUH_CONFIG_FILES],
        "wazuh_dir": WAZUH_DIR,
    }
