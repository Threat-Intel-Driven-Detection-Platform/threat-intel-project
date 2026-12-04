"""
GAK - Threat Intelligence & Detection Platform
==============================================
Single-file Streamlit frontend for the existing Threat-Intel-Driven Detection
project. It reads the project's real evidence files and SQLite database; it does
not modify them and it does not depend on the legacy app.py at runtime.

Run from the project root:
    py -m streamlit run GAK_app.py

Sections
    1. Imports and configuration
    2. Application constants
    3. Theme and styling
    4. Data access helpers (JSON / JSONL / SQLite)
    5. Data preparation and validation
    6. Formatting helpers
    7. Reusable UI components
    8. Sidebar, header
    9. Pages (Overview, Detection Alerts, IOC Inventory, MITRE ATT&CK,
       Risk Analysis, Wazuh Integration)
   10. Footer and entry point
"""

# =============================================================================
# 1. IMPORTS AND CONFIGURATION
# =============================================================================
import html as _html
import json
import sqlite3
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "threat_intel.db"
APP_VERSION = "1.0"

st.set_page_config(
    page_title="GAK | Threat Intelligence Platform",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

# =============================================================================
# 2. APPLICATION CONSTANTS
# =============================================================================
BG = "#080D14"
SIDEBAR = "#0B121C"
SURFACE = "#111B27"
SURFACE_2 = "#162332"
BORDER = "#263747"
TEAL = "#25D9B7"
CYAN = "#45B9E8"
TEXT = "#F0F5F9"
TEXT_2 = "#91A3B5"
VIOLET = "#A78BFA"

RISK_ORDER = ["Critical", "High", "Medium", "Low"]
RISK_COLORS = {"Critical": "#FF5364", "High": "#FF9D4D", "Medium": "#F2D35E", "Low": "#25D9B7"}
SERIES = [TEAL, CYAN, "#FF9D4D", VIOLET, "#F2D35E", "#FF5364"]

# Dataset registry. Paths and notes come from the existing application; the
# four sources are intentionally kept separate and never merged.
DATASETS = {
    "Production · official output": {
        "path": "results/detections.json",
        "scored": False,
        "synthetic": False,
        "short": "Production",
        "note": "Official Week 2 output. The supplied project currently contains zero real IOC matches in this dataset.",
    },
    "PCAP Ganna · scored case": {
        "path": "results/zeek-real-test/pcap_ganna/scored_detections.json",
        "scored": True,
        "synthetic": False,
        "short": "PCAP Ganna",
        "note": "15 detections from the supplied PCAP Ganna test, scored and joined to Zeek connection evidence. All matched connections are S0.",
    },
    "Synthetic lab · validation": {
        "path": "results/scored_synthetic_detections.json",
        "scored": True,
        "synthetic": True,
        "short": "Synthetic",
        "note": "Synthetic test data used to validate matching and scoring. Do not report these as real incidents.",
    },
    "MTA case · case validation": {
        "path": "results/zeek-real-test/mta-2025-01-22/detections-case-validation.json",
        "scored": False,
        "synthetic": False,
        "short": "MTA case",
        "note": "19 case-specific IOC matches retained for validation. Risk scoring is not included in this file.",
    },
}
DEFAULT_DATASET_INDEX = 1  # PCAP Ganna scored case (same default as the existing app)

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

PAGES = [
    ("overview", "◈", "Overview"),
    ("detections", "⚑", "Detection Alerts"),
    ("ioc", "▤", "IOC Inventory"),
    ("mitre", "◬", "MITRE ATT&CK"),
    ("risk", "▲", "Risk Analysis"),
    ("wazuh", "⛨", "Wazuh Integration"),
]
PAGE_META = {
    "overview": ("Security Operations Center",
                 "Unified visibility across threat intelligence, network detections, risk prioritization, and response evidence."),
    "detections": ("Detection Investigation Workspace",
                   "Search, filter and inspect IOC matches together with their network evidence and risk reasoning."),
    "ioc": ("Threat Intelligence Repository",
            "Explore and search the local IOC database by value, type and contributing feed."),
    "mitre": ("MITRE ATT&CK Evidence Review",
              "Evidence-aware technique mapping. Confirmed techniques, candidate hypotheses and unreviewed items are kept strictly apart."),
    "risk": ("Risk Intelligence & Prioritization",
             "Explainable investigation-priority scoring. A risk score is a prioritization signal, not proof of compromise."),
    "wazuh": ("SOC Correlation & Investigation",
              "IOC matches correlated with exported Wazuh alerts, risk scores and MITRE evidence review."),
}

# Numeric columns that may arrive as strings (e.g. Wazuh-decoded events).
NUMERIC_COLUMNS = ["risk_score", "port", "confidence", "orig_bytes", "resp_bytes"]
MISSING_STRINGS = {"", "null", "none", "nan", "n/a"}

LABELS = {
    "src_ip": "Source IP", "dst_ip": "Destination IP", "uid": "Zeek UID",
    "ioc_first_seen": "IOC First Seen", "orig_bytes": "Originator Bytes",
    "resp_bytes": "Responder Bytes", "conn_state": "Connection State",
    "ioc_value": "IOC Value", "ioc_type": "IOC Type", "match_id": "Match ID",
    "indicator_type": "Indicator Type", "evidence_source": "Evidence Source",
    "matched_field": "Matched Field", "risk_score": "Risk Score", "risk_level": "Risk Level",
    "threat_type": "Threat Type", "match_type": "Match Type",
}
MONO_KEYS = {"match_id", "indicator", "ioc_value", "src_ip", "dst_ip", "uid", "domain", "port", "matched_field"}

# =============================================================================
# 3. THEME AND STYLING
# =============================================================================
THEME_CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');
:root {{
  --bg:{BG}; --sidebar:{SIDEBAR}; --surface:{SURFACE}; --surface2:{SURFACE_2};
  --border:{BORDER}; --teal:{TEAL}; --cyan:{CYAN}; --text:{TEXT}; --text2:{TEXT_2};
}}
html, body, [class*="css"], .stApp {{ font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif; }}
.stApp {{ background: var(--bg); color: var(--text); }}
header[data-testid="stHeader"] {{ background: transparent; height: 0; }}
#MainMenu, footer {{ visibility: hidden; }}
.block-container {{ padding-top: 1.1rem; padding-bottom: 2rem; max-width: 1760px; }}
h1,h2,h3,h4 {{ color: var(--text) !important; letter-spacing: -0.02em; }}
p, label, li, .stMarkdown {{ color: #C9D5E0; }}
hr {{ border-color: var(--border); }}

/* ---- sidebar ---- */
section[data-testid="stSidebar"] {{ background: var(--sidebar); border-right: 1px solid var(--border); }}
section[data-testid="stSidebar"] .block-container {{ padding-top: 1.3rem; }}
.gk-brand {{ display:flex; align-items:center; gap:12px; margin-bottom:4px; }}
.gk-logo {{ width:38px; height:38px; border-radius:10px; background:linear-gradient(135deg,{TEAL},{CYAN});
  display:flex; align-items:center; justify-content:center; color:#04141A; font-weight:800; font-size:20px; letter-spacing:-0.04em; }}
.gk-word {{ font-size:25px; font-weight:800; color:var(--text); letter-spacing:0.04em; line-height:1; }}
.gk-word span {{ color:var(--teal); }}
.gk-subtitle {{ color:var(--text2); font-size:10px; letter-spacing:0.18em; font-weight:600; margin:2px 0 14px 50px; }}
.gk-side-label {{ color:var(--text2); font-size:10px; letter-spacing:0.16em; font-weight:700; margin:14px 0 8px 2px; text-transform:uppercase; }}
section[data-testid="stSidebar"] .stButton > button {{
  justify-content:flex-start; text-align:left; border-radius:9px; border:1px solid transparent;
  background:transparent; color:#B4C3D1; font-weight:500; padding:0.5rem 0.8rem; }}
section[data-testid="stSidebar"] .stButton > button:hover {{ background:{SURFACE_2}; color:var(--text); border-color:var(--border); }}
section[data-testid="stSidebar"] .stButton > button[kind="primary"],
section[data-testid="stSidebar"] .stButton > button[data-testid="stBaseButton-primary"] {{
  background:linear-gradient(90deg, rgba(37,217,183,.16), rgba(37,217,183,.04)); color:{TEAL};
  border:1px solid rgba(37,217,183,.35); border-left:3px solid {TEAL}; font-weight:700; }}
.gk-side-card {{ background:{SURFACE}; border:1px solid var(--border); border-radius:10px; padding:11px 12px; margin-top:8px; }}
.gk-side-card .t {{ color:var(--text); font-size:12px; font-weight:600; }}
.gk-side-card .d {{ color:var(--text2); font-size:11px; line-height:1.45; margin-top:5px; }}

/* ---- header ---- */
.gk-eyebrow {{ color:var(--teal); text-transform:uppercase; font-size:10.5px; letter-spacing:0.18em; font-weight:700; }}
.gk-title {{ color:var(--text); font-size:30px; font-weight:800; letter-spacing:-0.03em; line-height:1.15; margin:4px 0 4px 0; }}
.gk-desc {{ color:var(--text2); font-size:13.5px; line-height:1.5; max-width:880px; }}
.gk-chips {{ display:flex; gap:8px; justify-content:flex-end; flex-wrap:wrap; padding-top:6px; }}

/* ---- surfaces ---- */
.gk-card, [class*="st-key-card_"] {{
  background:{SURFACE}; border:1px solid var(--border); border-radius:12px; padding:16px 18px; margin-bottom:12px; }}
[class*="st-key-card_"] {{ box-shadow:0 1px 0 rgba(255,255,255,.02) inset; }}
.gk-sec {{ color:var(--text); font-size:12px; font-weight:700; letter-spacing:0.12em; text-transform:uppercase; margin-bottom:3px; }}
.gk-sec-sub {{ color:var(--text2); font-size:12px; margin-bottom:10px; line-height:1.45; }}
.gk-muted {{ color:var(--text2); font-size:12.5px; }}
.mono {{ font-family:'JetBrains Mono', Consolas, monospace; font-size:12.5px; color:#DCE7F0; }}

/* ---- KPI ---- */
.gk-kpi {{ background:{SURFACE}; border:1px solid var(--border); border-radius:12px; padding:14px 16px; position:relative; overflow:hidden; min-height:96px; }}
.gk-kpi::before {{ content:''; position:absolute; left:0; top:0; bottom:0; width:3px; background:var(--accent, {TEAL}); }}
.gk-kpi .l {{ color:var(--text2); font-size:10.5px; letter-spacing:0.13em; text-transform:uppercase; font-weight:600; }}
.gk-kpi .v {{ color:var(--text); font-size:31px; font-weight:800; letter-spacing:-0.03em; line-height:1.15; margin-top:4px; }}
.gk-kpi .s {{ color:var(--text2); font-size:11.5px; margin-top:2px; }}

/* ---- badges ---- */
.gk-badge {{ display:inline-block; padding:3px 9px; border-radius:99px; font-size:10.5px; font-weight:700; letter-spacing:0.06em;
  text-transform:uppercase; border:1px solid; white-space:nowrap; }}

/* ---- notices ---- */
.gk-notice {{ border-radius:10px; padding:10px 14px; margin:0 0 12px 0; font-size:13px; line-height:1.5; border:1px solid; }}
.gk-notice b {{ color:inherit; }}

/* ---- key/value grid ---- */
.gk-kv {{ display:grid; grid-template-columns: 38% 1fr; gap:7px 14px; align-items:baseline; }}
.gk-k {{ color:var(--text2); font-size:12px; }}
.gk-v {{ color:var(--text); font-size:13px; word-break:break-word; }}

/* ---- empty state ---- */
.gk-empty {{ border:1px dashed var(--border); border-radius:12px; padding:30px 18px; text-align:center; background:rgba(17,27,39,.55); }}
.gk-empty .t {{ color:var(--text); font-weight:600; font-size:14px; }}
.gk-empty .d {{ color:var(--text2); font-size:12.5px; margin-top:5px; line-height:1.5; }}

/* ---- pipeline ---- */
.gk-pipe {{ display:flex; gap:0; align-items:stretch; margin-bottom:12px; flex-wrap:wrap; }}
.gk-step {{ flex:1 1 180px; background:{SURFACE}; border:1px solid var(--border); padding:12px 16px; position:relative; }}
.gk-step:first-child {{ border-radius:12px 0 0 12px; }}
.gk-step:last-child {{ border-radius:0 12px 12px 0; }}
.gk-step + .gk-step {{ border-left:none; }}
.gk-step .n {{ color:var(--teal); font-size:10px; letter-spacing:0.16em; font-weight:700; }}
.gk-step .t {{ color:var(--text); font-weight:700; font-size:14px; margin-top:2px; }}
.gk-step .c {{ color:var(--text2); font-size:12px; margin-top:2px; }}

/* ---- score bar ---- */
.gk-bar {{ height:8px; border-radius:99px; background:{SURFACE_2}; overflow:hidden; border:1px solid var(--border); }}
.gk-bar > div {{ height:100%; border-radius:99px; }}

/* ---- tables / inputs ---- */
div[data-testid="stDataFrame"] {{ border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
.stTextInput input, .stSelectbox div[data-baseweb="select"] > div, .stMultiSelect div[data-baseweb="select"] > div {{
  background:{SURFACE_2} !important; border-color:var(--border) !important; color:var(--text) !important; }}
.stButton > button, .stDownloadButton > button {{ border-radius:9px; border:1px solid {BORDER}; background:{SURFACE_2}; color:#D8E4EE; }}
.stButton > button:hover, .stDownloadButton > button:hover {{ border-color:{TEAL}; color:#fff; }}
div[data-testid="stExpander"] {{ border:1px solid var(--border); border-radius:10px; background:{SURFACE}; }}
[data-testid="stPlotlyChart"] {{ background:transparent; }}
</style>
"""

st.markdown(THEME_CSS, unsafe_allow_html=True)

# =============================================================================
# 4. DATA ACCESS HELPERS
# =============================================================================
# Caches are keyed on the file modification time, so edited evidence is always
# re-read, while unchanged files are not parsed repeatedly. "Reload" also clears
# every cache explicitly.


def _mtime(path: Path):
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


@st.cache_data(show_spinner=False)
def _read_json_cached(path_str: str, mtime):
    path = Path(path_str)
    if mtime is None or not path.exists():
        return None, "missing"
    try:
        with path.open(encoding="utf-8-sig") as handle:
            return json.load(handle), "ok"
    except json.JSONDecodeError:
        return None, "invalid"
    except OSError:
        return None, "unreadable"


def load_json(rel: str):
    """Return (data, status); status is ok / missing / invalid / unreadable."""
    path = ROOT / rel
    return _read_json_cached(str(path), _mtime(path))


@st.cache_data(show_spinner=False)
def _read_jsonl_cached(path_str: str, mtime):
    path = Path(path_str)
    if mtime is None or not path.exists():
        return [], 0, "missing"
    records, errors = [], 0
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return [], 0, "unreadable"
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            errors += 1
            continue
        if isinstance(record, dict):
            records.append(record)
        else:
            errors += 1
    return records, errors, "ok"


def load_jsonl(rel: str):
    """Return (records, skipped_line_count, status)."""
    path = ROOT / rel
    return _read_jsonl_cached(str(path), _mtime(path))


@st.cache_data(show_spinner=False)
def _read_text_cached(path_str: str, mtime):
    path = Path(path_str)
    if mtime is None or not path.exists():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def load_text(rel: str):
    path = ROOT / rel
    return _read_text_cached(str(path), _mtime(path))


@st.cache_data(show_spinner=False)
def _db_query_cached(sql: str, params: tuple, mtime):
    """Read-only, parameterized SQLite query. Returns (DataFrame | None, error | None)."""
    if mtime is None or not DB_PATH.exists():
        return None, "Database file not found: data/threat_intel.db"
    connection = None
    try:
        connection = sqlite3.connect(f"{DB_PATH.resolve().as_uri()}?mode=ro", uri=True)
        return pd.read_sql_query(sql, connection, params=list(params)), None
    except Exception as exc:  # surfaced to the UI, never silently swallowed
        return None, str(exc)
    finally:
        if connection is not None:
            connection.close()


def db_query(sql: str, params: tuple = ()):
    return _db_query_cached(sql, tuple(params), _mtime(DB_PATH))


def db_has_table(name: str) -> bool:
    frame, _ = db_query("SELECT name FROM sqlite_master WHERE type='table' AND name = ?", (name,))
    return frame is not None and not frame.empty


def db_scalar(sql: str, params: tuple = ()):
    frame, _ = db_query(sql, params)
    if frame is None or frame.empty:
        return None
    return frame.iloc[0, 0]


def ioc_overview():
    """IOC database statistics. Returns dict with keys total/types/sources/derived/error."""
    out = {"total": None, "types": None, "sources": None, "derived": None, "error": None}
    if not DB_PATH.exists():
        out["error"] = "IOC database not found: data/threat_intel.db"
        return out
    if not db_has_table("iocs"):
        out["error"] = "Table 'iocs' was not found in data/threat_intel.db"
        return out
    total = db_scalar("SELECT COUNT(*) FROM iocs")
    out["total"] = int(total) if total is not None else None
    out["types"], err1 = db_query("SELECT ioc_type, COUNT(*) AS count FROM iocs GROUP BY ioc_type ORDER BY count DESC")
    out["sources"], err2 = db_query("SELECT source, COUNT(*) AS count FROM iocs GROUP BY source ORDER BY count DESC")
    out["error"] = err1 or err2
    if db_has_table("derived_observables"):
        derived = db_scalar("SELECT COUNT(*) FROM derived_observables")
        out["derived"] = int(derived) if derived is not None else None
    return out


# =============================================================================
# 5. DATA PREPARATION AND VALIDATION
# =============================================================================
def build_frame(records) -> pd.DataFrame:
    """DataFrame from a list of dict records; tolerant of missing columns."""
    if not isinstance(records, list):
        return pd.DataFrame()
    rows = [r for r in records if isinstance(r, dict)]
    frame = pd.DataFrame(rows)
    for column in NUMERIC_COLUMNS:
        if column in frame.columns:
            frame[column] = pd.to_numeric(frame[column], errors="coerce")
    return frame


def load_dataset(cfg: dict):
    """Return (DataFrame, status) for a dataset config."""
    data, status = load_json(cfg["path"])
    if status != "ok":
        return pd.DataFrame(), status
    if isinstance(data, dict):  # tolerate {"detections": [...]} wrappers
        data = data.get("detections", [])
    return build_frame(data), "ok"


def has_risk(df: pd.DataFrame) -> bool:
    return (not df.empty) and "risk_score" in df.columns and bool(df["risk_score"].notna().any())


def risk_counts(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty or "risk_level" not in df.columns:
        return pd.DataFrame({"Risk Level": [], "Count": []})
    counts = df["risk_level"].astype(str).value_counts()
    return pd.DataFrame({"Risk Level": RISK_ORDER, "Count": [int(counts.get(level, 0)) for level in RISK_ORDER]})


def level_count(df: pd.DataFrame, level: str) -> int:
    if df.empty or "risk_level" not in df.columns:
        return 0
    return int((df["risk_level"].astype(str) == level).sum())


def mitre_confirmed_count(mapping):
    """Confirmed technique count taken from the mapping file (None if unavailable)."""
    if not isinstance(mapping, dict):
        return None
    summary = mapping.get("summary")
    if isinstance(summary, dict) and isinstance(summary.get("confirmed_techniques"), int):
        return summary["confirmed_techniques"]
    confirmed = mapping.get("confirmed_mappings")
    return len(confirmed) if isinstance(confirmed, list) else None


def as_list(value):
    return value if isinstance(value, list) else []


def as_dict(value):
    return value if isinstance(value, dict) else {}


def to_number(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return None if number != number else number


def build_wazuh_rows(alerts, reviews):
    """Flatten exported Wazuh alerts + per-alert MITRE reviews into table rows."""
    rows = []
    for idx, alert in enumerate(alerts):
        event = as_dict(alert.get("data"))
        rule = as_dict(alert.get("rule"))
        match_id = "" if is_missing(event.get("match_id")) else str(event.get("match_id"))
        review = as_dict(reviews.get(match_id))
        rows.append({
            "_idx": idx,
            "Match ID": match_id,
            "Wazuh Time": alert.get("timestamp", ""),
            "Indicator": clean(event.get("indicator")) or "",
            "IOC Value": clean(event.get("ioc_value")) or "",
            "IOC Type": clean(event.get("ioc_type")) or clean(event.get("indicator_type")) or "",
            "IOC Source": clean(event.get("source")) or "",
            "Confidence": to_number(event.get("confidence")),
            "Threat Type": clean(event.get("threat_type")) or "",
            "Match Type": clean(event.get("match_type")) or "",
            "Source IP": clean(event.get("src_ip")) or "",
            "Destination IP": clean(event.get("dst_ip")) or "",
            "Port": to_number(event.get("port")),
            "Connection State": clean(event.get("conn_state")) or "",
            "Risk Score": to_number(event.get("risk_score")),
            "Risk Level": clean(event.get("risk_level")) or "",
            "Rule ID": str(rule.get("id", "")),
            "Alert Level": to_number(rule.get("level")),
            "Rule Description": rule.get("description", ""),
            "MITRE Review": review.get("mapping_status", "not_reviewed"),
            "Confirmed MITRE IDs": ", ".join(str(x) for x in as_list(review.get("confirmed_techniques"))),
            "MITRE Reason": review.get("reason", ""),
        })
    return pd.DataFrame(rows)


# =============================================================================
# 6. FORMATTING HELPERS
# =============================================================================
def esc(value) -> str:
    return _html.escape("" if value is None else str(value))


def is_missing(value) -> bool:
    if value is None:
        return True
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) == 0
    try:
        if pd.isna(value):
            return True
    except (TypeError, ValueError):
        pass
    return isinstance(value, str) and value.strip().lower() in MISSING_STRINGS


def clean(value):
    """Return value, or None when it is a missing / 'null' placeholder."""
    return None if is_missing(value) else value


def label(key: str) -> str:
    return LABELS.get(key, str(key).replace("_", " ").title())


def fmt_value(key: str, value) -> str:
    if isinstance(value, (list, tuple, set)):
        text = ", ".join(str(v) for v in value)
    elif isinstance(value, bool):
        text = "Yes" if value else "No"
    elif isinstance(value, (int, float)):
        number = float(value)
        if number.is_integer():
            text = f"{int(number):,}" if key in {"orig_bytes", "resp_bytes"} else str(int(number))
        else:
            text = f"{number:.2f}"
    else:
        text = str(value)
    safe = esc(text)
    return f"<span class='mono'>{safe}</span>" if key in MONO_KEYS else safe


def html_block(markup: str):
    """Render HTML without Markdown turning indented lines into code blocks."""
    st.markdown("".join(line.strip() for line in markup.strip().splitlines()), unsafe_allow_html=True)


def pretty(df: pd.DataFrame) -> pd.DataFrame:
    return df.rename(columns={c: label(c) for c in df.columns})


# =============================================================================
# 7. REUSABLE UI COMPONENTS
# =============================================================================
def _stretch_call(function, *args, **kwargs):
    """Call a Streamlit element stretched to full width across Streamlit versions."""
    for extra in ({"width": "stretch"}, {"use_container_width": True}):
        try:
            return function(*args, **extra, **kwargs)
        except Exception:
            continue
    return function(*args, **kwargs)


def badge(text, color=TEAL) -> str:
    return (f"<span class='gk-badge' style='color:{color};border-color:{color}66;background:{color}1F'>"
            f"{esc(text)}</span>")


def risk_badge(level) -> str:
    level = str(level)
    return badge(level, RISK_COLORS.get(level, TEXT_2))


STATUS_STYLE = {
    "confirmed": ("Confirmed", TEAL),
    "candidate_only": ("Candidate", CYAN),
    "candidate": ("Candidate", CYAN),
    "not_confirmed": ("Not confirmed", VIOLET),
    "not_reviewed": ("Not reviewed", TEXT_2),
}


def status_badge(status) -> str:
    text, color = STATUS_STYLE.get(str(status), (str(status).replace("_", " ").title(), TEXT_2))
    return badge(text, color)


def notice(kind: str, text: str):
    palette = {
        "info": (CYAN, "#0E2230"),
        "warn": ("#F2D35E", "#2A2410"),
        "danger": ("#FF5364", "#2B1117"),
        "ok": (TEAL, "#0C2420"),
    }
    color, background = palette.get(kind, palette["info"])
    html_block(f"<div class='gk-notice' style='color:{color};border-color:{color}66;background:{background}'>{text}</div>")


def empty_state(title: str, detail: str = ""):
    html_block(f"<div class='gk-empty'><div class='t'>{esc(title)}</div><div class='d'>{esc(detail)}</div></div>")


def section(title: str, subtitle: str = ""):
    sub = f"<div class='gk-sec-sub'>{esc(subtitle)}</div>" if subtitle else "<div style='height:8px'></div>"
    html_block(f"<div class='gk-sec'>{esc(title)}</div>{sub}")


def card(key: str):
    """Styled container. Uses keyed containers; falls back on older Streamlit."""
    try:
        return st.container(key=f"card_{key}")
    except TypeError:
        return st.container(border=True)


def kpi_html(label_text: str, value, sub: str = "", accent: str = TEAL) -> str:
    return (f"<div class='gk-kpi' style='--accent:{accent}'><div class='l'>{esc(label_text)}</div>"
            f"<div class='v'>{esc(value)}</div><div class='s'>{esc(sub)}</div></div>")


def kpi_row(items):
    """items: list of (label, value, sub, accent)."""
    columns = st.columns(len(items))
    for column, (name, value, sub, accent) in zip(columns, items):
        with column:
            html_block(kpi_html(name, value, sub, accent))


def kv_card(title: str, record: dict, keys, extra_html: str = ""):
    rows = []
    for key in keys:
        value = record.get(key)
        if is_missing(value):
            continue
        rows.append(f"<div class='gk-k'>{esc(label(key))}</div><div class='gk-v'>{fmt_value(key, value)}</div>")
    body = "".join(rows) if rows else "<div class='gk-muted'>No fields available in this dataset.</div>"
    html_block(f"<div class='gk-card'><div class='gk-sec'>{esc(title)}</div><div style='height:8px'></div>"
               f"<div class='gk-kv'>{body}</div>{extra_html}</div>")


def style_fig(fig, height=300, legend=True):
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#C9D5E0", family="Inter, sans-serif", size=12),
        margin=dict(l=6, r=6, t=6, b=6), height=height, showlegend=legend,
        legend=dict(font=dict(color=TEXT_2), bgcolor="rgba(0,0,0,0)"),
        hoverlabel=dict(bgcolor=SURFACE_2, font_color=TEXT, bordercolor=BORDER),
    )
    fig.update_xaxes(gridcolor="#1B2A39", zerolinecolor=BORDER, linecolor=BORDER, tickfont=dict(color=TEXT_2))
    fig.update_yaxes(gridcolor="#1B2A39", zerolinecolor=BORDER, linecolor=BORDER, tickfont=dict(color=TEXT_2))
    return fig


def show_chart(fig, key=None):
    kwargs = {"config": {"displayModeBar": False}}
    if key:
        kwargs["key"] = key
    _stretch_call(st.plotly_chart, fig, **kwargs)


def donut(names, values, colors=None, center_text=""):
    fig = go.Figure(go.Pie(
        labels=list(names), values=list(values), hole=0.68, sort=False,
        marker=dict(colors=colors or SERIES, line=dict(color=SURFACE, width=3)),
        textinfo="percent", textfont=dict(color="#0B121C", size=12),
        hovertemplate="%{label}: %{value}<extra></extra>",
    ))
    style_fig(fig, height=270)
    if center_text:
        fig.add_annotation(text=f"<b>{esc(center_text)}</b>", x=0.5, y=0.5, showarrow=False,
                           font=dict(size=26, color=TEXT))
    return fig


def hbar(frame: pd.DataFrame, category: str, value: str, color=TEAL, height=280):
    ordered = frame.sort_values(value, ascending=True)
    fig = go.Figure(go.Bar(
        x=ordered[value], y=ordered[category].astype(str), orientation="h", text=ordered[value],
        textposition="outside", marker=dict(color=color), cliponaxis=False,
        hovertemplate="%{y}: %{x}<extra></extra>", textfont=dict(color=TEXT_2),
    ))
    style_fig(fig, height=height, legend=False)
    fig.update_yaxes(showgrid=False)
    return fig


def table_config(columns):
    """Column configuration (progress bars for score-like columns) for displayed columns."""
    try:
        config = {}
        for key, maximum in (("risk_score", 100), ("confidence", 100)):
            name = label(key)
            if name in columns:
                config[name] = st.column_config.ProgressColumn(name, min_value=0, max_value=maximum, format="%d")
        return config or None
    except Exception:
        return None


def show_table(df: pd.DataFrame, select: bool = False, key: str = None, config=None):
    """Render a dataframe. When select=True returns the selection event (or None if unsupported)."""
    base = {"hide_index": True}
    if config:
        base["column_config"] = config
    attempts = []
    for stretch in ({"width": "stretch"}, {"use_container_width": True}):
        if select:
            attempts.append({**stretch, **base, "on_select": "rerun", "selection_mode": "single-row", "key": key})
    for stretch in ({"width": "stretch"}, {"use_container_width": True}):
        attempts.append({**stretch, **base})
    for index, kwargs in enumerate(attempts):
        try:
            result = st.dataframe(df, **kwargs)
            return result if (select and "on_select" in kwargs) else None
        except Exception:
            if index == len(attempts) - 1:
                raise
    return None


def pick_row(view: pd.DataFrame, event, key: str, describe):
    """Row position (in `view`) chosen via table selection, falling back to a selectbox."""
    if view.empty:
        return None
    rows = []
    if event is not None:
        try:
            rows = list(event.selection.rows)
        except Exception:
            rows = []
        if rows and 0 <= int(rows[0]) < len(view):
            return int(rows[0])
        st.caption("Select a row in the table above to inspect it. Showing the first record.")
        return 0
    options = list(range(len(view)))
    return st.selectbox("Select record to inspect", options, key=f"{key}_fallback",
                        format_func=lambda i: describe(view.iloc[i]))


def score_bar(score, level) -> str:
    value = max(0.0, min(100.0, float(score)))
    color = RISK_COLORS.get(str(level), TEAL)
    return (f"<div style='display:flex;align-items:center;gap:14px'>"
            f"<div style='font-size:34px;font-weight:800;color:{color};line-height:1'>{int(round(value))}"
            f"<span style='font-size:14px;color:{TEXT_2};font-weight:600'> /100</span></div>"
            f"<div style='flex:1'><div class='gk-bar'><div style='width:{value}%;background:{color}'></div></div></div></div>")


# Documented maxima of each scoring category (from the existing scoring table).
SCORE_COMPONENTS = [
    ("confidence_points", "Confidence", 30),
    ("threat_type_points", "Threat classification", 12),
    ("match_type_points", "Match type", 20),
    ("network_evidence_points", "Network evidence", 15),
]


def risk_assessment_panel(record: dict):
    """Structured Risk Assessment block for one detection / alert record."""
    score = to_number(record.get("risk_score"))
    level = clean(record.get("risk_level")) or ""
    details = as_dict(record.get("risk_score_details"))
    if score is None and not details:
        html_block("<div class='gk-card'><div class='gk-sec'>Risk Assessment</div><div style='height:8px'></div>"
                   "<div class='gk-muted'>Risk scoring is not included in this dataset.</div></div>")
        return
    head = ""
    if score is not None:
        head = f"<div style='display:flex;align-items:center;gap:12px;margin-bottom:12px'>{risk_badge(level) if level else ''}</div>" \
               + score_bar(score, level)
    comp_rows = ""
    for key, name, maximum in SCORE_COMPONENTS:
        points = to_number(details.get(key))
        if points is None:
            continue
        pct = 0 if maximum == 0 else max(0, min(100, points / maximum * 100))
        comp_rows += (f"<div class='gk-k'>{esc(name)}</div><div class='gk-v'>"
                      f"<div style='display:flex;align-items:center;gap:10px'><span class='mono' style='min-width:62px'>"
                      f"{points:g} / {maximum}</span><div class='gk-bar' style='flex:1'><div style='width:{pct}%;background:{CYAN}'></div></div></div></div>")
    components = f"<div class='gk-kv' style='margin-top:14px'>{comp_rows}</div>" if comp_rows else ""
    raw, raw_max = to_number(details.get("raw_score")), to_number(details.get("maximum_raw_score"))
    raw_line = f"<div class='gk-muted' style='margin-top:10px'>Raw score {raw:g} of {raw_max:g}</div>" if raw is not None and raw_max else ""
    reasons = as_list(details.get("reasons"))
    reason_html = ""
    if reasons:
        items = "".join(f"<li style='margin-bottom:4px'>{esc(r)}</li>" for r in reasons)
        reason_html = f"<div class='gk-k' style='margin-top:14px'>Reasons</div><ul style='margin:6px 0 0 18px;padding:0;color:#C9D5E0;font-size:13px'>{items}</ul>"
    interp = clean(details.get("interpretation"))
    interp_html = (f"<div class='gk-notice' style='margin-top:12px;color:{CYAN};border-color:{CYAN}55;background:#0E2230'>"
                   f"<b>Interpretation.</b> {esc(interp)}</div>") if interp else ""
    html_block(f"<div class='gk-card'><div class='gk-sec'>Risk Assessment</div><div style='height:10px'></div>"
               f"{head}{components}{raw_line}{reason_html}{interp_html}</div>")


def dataset_chip(ctx) -> str:
    return badge("Synthetic data", "#F2D35E") if ctx["cfg"]["synthetic"] else badge("Project data", TEAL)


# =============================================================================
# 8. SIDEBAR AND HEADER
# =============================================================================
def render_sidebar():
    if "page" not in st.session_state:
        st.session_state["page"] = "overview"
    with st.sidebar:
        html_block("<div class='gk-brand'><div class='gk-logo'>G</div><div class='gk-word'>GAK<span>.</span></div></div>"
                   "<div class='gk-subtitle'>THREAT INTELLIGENCE PLATFORM</div>")
        html_block("<div class='gk-side-label'>Navigation</div>")
        for key, icon, title in PAGES:
            active = st.session_state["page"] == key
            clicked = _stretch_call(st.button, f"{icon}   {title}", key=f"nav_{key}",
                                    type="primary" if active else "secondary")
            if clicked and not active:
                st.session_state["page"] = key
                st.rerun()

        html_block("<div class='gk-side-label'>Data context</div>")
        names = list(DATASETS.keys())
        dataset_name = st.selectbox("Detection dataset", names, index=DEFAULT_DATASET_INDEX, key="dataset_select")
        cfg = DATASETS[dataset_name]
        if cfg["synthetic"]:
            html_block(f"{badge('Synthetic data', '#F2D35E')} &nbsp; {badge('Not real incidents', '#FF5364')}")
        else:
            html_block(f"{badge('Project data', TEAL)} &nbsp; {badge('Not synthetic', CYAN)}")
        html_block(f"<div class='gk-side-card'><div class='t'>{esc(cfg['short'])} dataset</div>"
                   f"<div class='d'>{esc(cfg['note'])}</div></div>")
        html_block(f"<div class='gk-side-card'><div class='t'>Local deployment</div>"
                   f"<div class='d'>GAK v{APP_VERSION} · local project data only. No external telemetry is sent.</div></div>")
    return dataset_name, cfg


def render_header(ctx):
    page = st.session_state["page"]
    title, description = PAGE_META[page]
    page_name = next(t for k, _, t in PAGES if k == page)
    context_chip = {
        "overview": f"{badge(ctx['cfg']['short'], CYAN)} {dataset_chip(ctx)}",
        "detections": f"{badge(ctx['cfg']['short'], CYAN)} {dataset_chip(ctx)}",
        "risk": f"{badge(ctx['cfg']['short'], CYAN)} {dataset_chip(ctx)}",
        "ioc": badge("SQLite · read-only", CYAN),
        "mitre": badge("mitre/mapping.json", CYAN),
        "wazuh": badge("Offline exported evidence", "#F2D35E"),
    }[page]
    left, right = st.columns([3, 2])
    with left:
        html_block(f"<div class='gk-eyebrow'>GAK &nbsp;/&nbsp; {esc(page_name)}</div>"
                   f"<div class='gk-title'>{esc(title)}</div><div class='gk-desc'>{esc(description)}</div>")
    with right:
        html_block(f"<div class='gk-chips'>{badge('● Local data', TEAL)} {context_chip}</div>")
        spacer, button_col = st.columns([3, 1.2])
        with button_col:
            if _stretch_call(st.button, "⟳ Reload", key="reload_data", help="Clear caches and re-read local evidence files"):
                st.cache_data.clear()
                st.rerun()
    if ctx["cfg"]["synthetic"] and page in {"overview", "detections", "risk"}:
        notice("warn", "<b>Synthetic validation dataset.</b> These events exist to test matching and scoring. They are not real-world incidents.")
    if ctx["status"] == "missing":
        notice("danger", f"<b>Dataset file not found:</b> <span class='mono'>{esc(ctx['cfg']['path'])}</span>")
    elif ctx["status"] in {"invalid", "unreadable"}:
        notice("danger", f"<b>Dataset file could not be read</b> ({esc(ctx['status'])}): <span class='mono'>{esc(ctx['cfg']['path'])}</span>")
    elif ctx["name"].startswith("Production") and ctx["df"].empty and page in {"overview", "detections", "risk"}:
        notice("info", "No real detections are present in the official output. This is consistent with the project README: "
                       "the captured traffic and the IOC feed cover different time periods.")


# =============================================================================
# 9. PAGES
# =============================================================================
# ---------------------------------------------------------------- Overview ---
def page_overview(ctx):
    df = ctx["df"]
    ioc = ioc_overview()
    mapping, _ = load_json(MITRE_MAPPING_PATH)
    confirmed = mitre_confirmed_count(mapping)

    # Situation strip - everything is derived from the loaded data.
    facts = [f"<b>{len(df):,}</b> detection{'s' if len(df) != 1 else ''} in <b>{esc(ctx['cfg']['short'])}</b>"]
    if "conn_state" in df.columns and df["conn_state"].notna().any():
        states = df["conn_state"].astype(str).value_counts()
        facts.append("connection states: " + ", ".join(f"<b>{esc(s)}</b> ×{n}" for s, n in states.items()))
    if "indicator" in df.columns and not df.empty:
        facts.append(f"<b>{df['indicator'].nunique()}</b> unique indicator{'s' if df['indicator'].nunique() != 1 else ''}")
    notice("info", " &nbsp;·&nbsp; ".join(facts) + " &nbsp;·&nbsp; Risk scores prioritize investigation; they do not prove compromise.")

    kpi_row([
        ("IOC records", f"{ioc['total']:,}" if ioc["total"] is not None else "—", "local SQLite database" if ioc["total"] is not None else "database unavailable", TEAL),
        ("Detections", f"{len(df):,}", ctx["cfg"]["short"], CYAN),
        ("Critical risk", f"{level_count(df, 'Critical'):,}", "scored detections" if has_risk(df) else "not scored", RISK_COLORS["Critical"]),
        ("High risk", f"{level_count(df, 'High'):,}", "scored detections" if has_risk(df) else "not scored", RISK_COLORS["High"]),
        ("MITRE confirmed", f"{confirmed:,}" if confirmed is not None else "—", "per mitre/mapping.json", VIOLET),
    ])

    left, right = st.columns([5, 3])
    with left:
        with card("activity"):
            section("Detection activity by indicator type", "Number of IOC matches per indicator type in the selected dataset.")
            if not df.empty and "indicator_type" in df.columns:
                counts = df["indicator_type"].fillna("unknown").astype(str).value_counts().rename_axis("Type").reset_index(name="Count")
                fig = px.bar(counts, x="Type", y="Count", color="Type", color_discrete_sequence=SERIES, text="Count")
                style_fig(fig, height=270, legend=False)
                fig.update_traces(textposition="outside", cliponaxis=False)
                fig.update_xaxes(title="")
                fig.update_yaxes(title="Detections")
                show_chart(fig, "ov_activity")
            else:
                empty_state("No detection activity to chart", "The selected dataset has no records with an indicator type.")
    with right:
        with card("risk"):
            section("Risk distribution", "Investigation-priority levels.")
            if has_risk(df) and "risk_level" in df.columns:
                rc = risk_counts(df)
                rc = rc[rc["Count"] > 0]
                show_chart(donut(rc["Risk Level"], rc["Count"], [RISK_COLORS[x] for x in rc["Risk Level"]], str(len(df))), "ov_risk")
            else:
                empty_state("No scored detections", "This dataset does not include risk scores.")

    left, right = st.columns([5, 3])
    with left:
        with card("recent"):
            section("Recent detection activity", "Latest records, newest first. Only columns present in the dataset are shown.")
            if df.empty:
                empty_state("No detections available", "No records were found for the selected dataset.")
            else:
                columns = [c for c in ["timestamp", "indicator", "indicator_type", "risk_score", "risk_level", "source"] if c in df.columns]
                recent = df.sort_values("timestamp", ascending=False) if "timestamp" in df.columns else df
                view = pretty(recent[columns].head(8))
                show_table(view, config=table_config(view.columns))
    with right:
        with card("sources"):
            section("Intelligence sources", "IOC records contributed by each feed.")
            if ioc["sources"] is not None and not ioc["sources"].empty:
                show_chart(hbar(ioc["sources"], "source", "count", TEAL, 240), "ov_sources")
            else:
                empty_state("IOC source breakdown unavailable", ioc["error"] or "The IOC table is empty.")


# -------------------------------------------------------- Detection Alerts ---
def page_detections(ctx):
    df = ctx["df"]
    if df.empty:
        empty_state("No detections in the selected dataset", "Choose another dataset in the sidebar, or verify the evidence file.")
        return

    filtered = df.copy()
    with card("filters"):
        section("Filters", "All filters combine. Search covers every text field except the score explanation.")
        c1, c2, c3, c4 = st.columns([1.2, 1.2, 1.4, 2])
        with c1:
            if "indicator_type" in df.columns:
                options = sorted(df["indicator_type"].dropna().astype(str).unique())
                chosen = st.multiselect("Indicator type", options, default=options)
                filtered = filtered[filtered["indicator_type"].astype(str).isin(chosen)]
        with c2:
            if "risk_level" in df.columns and df["risk_level"].notna().any():
                options = [x for x in RISK_ORDER if x in set(df["risk_level"].astype(str))] + \
                          sorted(set(df["risk_level"].dropna().astype(str)) - set(RISK_ORDER))
                chosen = st.multiselect("Risk level", options, default=options)
                filtered = filtered[filtered["risk_level"].astype(str).isin(chosen)]
            else:
                st.caption("Risk level: not available in this dataset")
        with c3:
            if "source" in df.columns:
                options = sorted(df["source"].dropna().astype(str).unique())
                chosen = st.multiselect("Threat source", options, default=options)
                filtered = filtered[filtered["source"].astype(str).isin(chosen)]
        with c4:
            term = st.text_input("Search", placeholder="Indicator, IP, domain, UID or match ID")
        if term:
            searchable = [c for c in filtered.columns if c != "risk_score_details"]
            mask = filtered[searchable].astype(str).apply(
                lambda col: col.str.contains(term, case=False, regex=False, na=False)).any(axis=1)
            filtered = filtered[mask]

    filtered = filtered.reset_index(drop=True)
    high_critical = level_count(filtered, "High") + level_count(filtered, "Critical")
    kpi_row([
        ("Matching detections", f"{len(filtered):,}", f"of {len(df):,} in dataset", TEAL),
        ("Unique indicators", f"{filtered['indicator'].nunique():,}" if "indicator" in filtered.columns else "—", "distinct IOC values", CYAN),
        ("Threat sources", f"{filtered['source'].nunique():,}" if "source" in filtered.columns else "—", "contributing feeds", VIOLET),
        ("High / Critical", f"{high_critical:,}" if has_risk(df) else "—", "scored detections" if has_risk(df) else "not scored", RISK_COLORS["High"]),
    ])

    with card("table"):
        section("Detections", f"{len(filtered):,} matching record(s). Select a row to open the investigation panel.")
        preferred = ["timestamp", "indicator", "indicator_type", "risk_score", "risk_level", "threat_type", "match_type",
                     "src_ip", "dst_ip", "port", "evidence_source", "source", "uid"]
        columns = [c for c in preferred if c in filtered.columns]
        if filtered.empty:
            empty_state("No records match the current filters", "Relax a filter or clear the search term.")
            return
        view = pretty(filtered[columns])
        event = show_table(view, select=True, key="det_table", config=table_config(view.columns))

    position = pick_row(filtered, event, "det", lambda r: f"{r.get('indicator', 'Detection')} · {r.get('match_id', '')}")
    if position is None:
        return
    record = filtered.iloc[position].to_dict()
    render_investigation(record)


def render_investigation(record: dict):
    level = clean(record.get("risk_level"))
    chips = " ".join(x for x in [
        risk_badge(level) if level else "",
        badge(record["match_type"], CYAN) if not is_missing(record.get("match_type")) else "",
        badge(record["evidence_source"], VIOLET) if not is_missing(record.get("evidence_source")) else "",
    ] if x)
    html_block(f"<div class='gk-sec' style='margin-top:6px'>Detection investigation</div>"
               f"<div style='display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:4px 0 12px 0'>"
               f"<span class='mono' style='font-size:20px;color:{TEXT}'>{esc(record.get('indicator', 'Detection'))}</span>{chips}</div>")
    col_a, col_b = st.columns(2)
    with col_a:
        kv_card("1 · IOC information", record, ["match_id", "timestamp", "indicator", "ioc_value", "indicator_type", "ioc_type"])
        kv_card("2 · Threat intelligence", record, ["source", "threat_type", "malware", "confidence", "ioc_first_seen"])
    with col_b:
        kv_card("3 · Network evidence", record, ["evidence_source", "src_ip", "dst_ip", "port", "protocol", "domain",
                                                 "uid", "conn_state", "orig_bytes", "resp_bytes"])
        kv_card("5 · Match information", record, ["match_type", "matched_field"])
    risk_assessment_panel(record)


# ----------------------------------------------------------- IOC Inventory ---
def page_ioc(ctx):
    ioc = ioc_overview()
    if ioc["total"] is None:
        empty_state("IOC database unavailable", ioc["error"] or "The database could not be read.")
        return
    if ioc["error"]:
        notice("danger", f"<b>Database query warning:</b> {esc(ioc['error'])}")

    type_frame = ioc["types"] if ioc["types"] is not None else pd.DataFrame(columns=["ioc_type", "count"])
    source_frame = ioc["sources"] if ioc["sources"] is not None else pd.DataFrame(columns=["source", "count"])
    kpi_row([
        ("IOC records", f"{ioc['total']:,}", "rows in iocs table", TEAL),
        ("IOC types", f"{len(type_frame):,}", "distinct ioc_type values", CYAN),
        ("Intelligence sources", f"{len(source_frame):,}", "contributing feeds", VIOLET),
        ("Derived observables", f"{ioc['derived']:,}" if ioc["derived"] is not None else "—",
         "derived_observables table" if ioc["derived"] is not None else "table not present", "#F2D35E"),
    ])

    left, right = st.columns(2)
    with left:
        with card("iocTypes"):
            section("IOC type distribution", "IP addresses, domains, URLs, hashes and any other types present.")
            if type_frame.empty:
                empty_state("No IOC records", "The iocs table is empty.")
            else:
                show_chart(donut(type_frame["ioc_type"].astype(str), type_frame["count"], SERIES, f"{ioc['total']:,}"), "ioc_types")
    with right:
        with card("iocSources"):
            section("Threat intelligence source distribution", "Records contributed by each feed.")
            if source_frame.empty:
                empty_state("No source data", "The iocs table is empty.")
            else:
                show_chart(hbar(source_frame, "source", "count", TEAL, 270), "ioc_sources")

    with card("iocSearch"):
        section("IOC search workspace", "Parameterized, read-only query against the local SQLite database (max 500 rows).")
        c1, c2 = st.columns([3, 1])
        with c1:
            term = st.text_input("Search IOC value", placeholder="Domain, IP, URL or hash", key="ioc_term")
        with c2:
            types = ["All"] + type_frame["ioc_type"].astype(str).tolist()
            selected_type = st.selectbox("IOC type", types, key="ioc_type_filter")

        sql = "SELECT ioc, ioc_type, source, threat_type, malware, confidence, first_seen, last_seen FROM iocs"
        where, params = [], []
        if term:
            escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("ioc LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped}%")
        if selected_type != "All":
            where.append("ioc_type = ?")
            params.append(selected_type)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY confidence DESC LIMIT 500"
        result, error = db_query(sql, tuple(params))
        if error:
            notice("danger", f"<b>IOC query failed:</b> {esc(error)}")
        elif result is None or result.empty:
            empty_state("No IOC records match", "Try a shorter search term or choose a different IOC type.")
        else:
            st.caption(f"Showing {len(result):,} record(s) (maximum 500 per query)")
            view = result.rename(columns={
                "ioc": "IOC", "ioc_type": "IOC Type", "source": "Source", "threat_type": "Threat Type", "malware": "Malware",
                "confidence": "Confidence", "first_seen": "First Seen", "last_seen": "Last Seen"})
            config = None
            try:
                config = {"Confidence": st.column_config.ProgressColumn("Confidence", min_value=0, max_value=100, format="%d")}
            except Exception:
                pass
            show_table(view, config=config)


# ----------------------------------------------------------- MITRE ATT&CK ---
def page_mitre(ctx):
    mapping, status = load_json(MITRE_MAPPING_PATH)
    if status != "ok" or not isinstance(mapping, dict):
        reason = {"missing": "was not found", "invalid": "is not valid JSON", "unreadable": "could not be read"}.get(status, "is unavailable")
        empty_state("MITRE mapping unavailable", f"{MITRE_MAPPING_PATH} {reason}. No techniques are shown or inferred.")
        return

    summary = as_dict(mapping.get("summary"))
    confirmed = as_list(mapping.get("confirmed_mappings"))
    candidates = as_list(mapping.get("candidate_techniques"))
    reviewed = [r for r in as_list(mapping.get("detections_reviewed")) if isinstance(r, dict)]

    kpi_row([
        ("Detections reviewed", summary.get("total_detections_reviewed", "—"), "per mapping summary", CYAN),
        ("Confirmed techniques", summary.get("confirmed_techniques", len(confirmed)), "evidence-supported only", TEAL),
        ("Candidate techniques", summary.get("candidate_techniques", len(candidates)), "hypotheses, not detections", VIOLET),
    ])
    notice("warn", "<b>Mapping policy.</b> An IOC match alone is insufficient evidence to confirm an ATT&CK technique. "
                   "Only behavior supported by available telemetry may be mapped. Candidates are hypotheses.")
    if summary.get("conclusion"):
        notice("info", f"<b>Conclusion in mapping file:</b> {esc(summary['conclusion'])}")

    left, right = st.columns([3, 2])
    with left:
        with card("mitreOverview"):
            section("Mapping overview", "Reviewed detections grouped by mapping status.")
            if reviewed:
                tally = {}
                for item in reviewed:
                    key = str(item.get("mapping_status", "not_reviewed"))
                    count = item.get("detection_count")
                    tally[key] = tally.get(key, 0) + (int(count) if isinstance(count, (int, float)) else 1)
                names = [STATUS_STYLE.get(k, (k, TEXT_2))[0] for k in tally]
                colors = [STATUS_STYLE.get(k, (k, TEXT_2))[1] for k in tally]
                fig = go.Figure(go.Bar(x=list(tally.values()), y=names, orientation="h", marker=dict(color=colors),
                                       text=list(tally.values()), textposition="outside", cliponaxis=False,
                                       textfont=dict(color=TEXT_2)))
                style_fig(fig, height=180, legend=False)
                fig.update_xaxes(title="Detections")
                fig.update_yaxes(showgrid=False)
                show_chart(fig, "mitre_overview")
            else:
                empty_state("No reviewed detections in the mapping file", "")
    with right:
        with card("mitreLegend"):
            section("Status legend")
            html_block(
                f"<div style='display:grid;gap:9px'>"
                f"<div>{status_badge('confirmed')} <span class='gk-muted'>supported by observed behavior</span></div>"
                f"<div>{status_badge('candidate_only')} <span class='gk-muted'>hypothesis; more evidence required</span></div>"
                f"<div>{status_badge('not_confirmed')} <span class='gk-muted'>reviewed, behavior not established</span></div>"
                f"<div>{status_badge('not_reviewed')} <span class='gk-muted'>no review available</span></div></div>")

    with card("mitreConfirmed"):
        section("Confirmed mappings", "Only techniques confirmed by evidence appear here.")
        if confirmed:
            show_table(pd.DataFrame([c if isinstance(c, dict) else {"mapping": c} for c in confirmed]))
        else:
            empty_state("No ATT&CK techniques are confirmed", "The current mapping file confirms none. This is reported honestly; nothing is inferred from IOC matches.")

    with card("mitreCandidates"):
        section("Candidate techniques", "Hypotheses for future investigation. Not detected behavior.")
        if candidates:
            columns = st.columns(2)
            for i, item in enumerate(c for c in candidates if isinstance(c, dict)):
                with columns[i % 2]:
                    html_block(
                        f"<div class='gk-card' style='margin-bottom:8px'>"
                        f"<div style='display:flex;justify-content:space-between;align-items:center'>"
                        f"<span class='mono' style='font-size:15px;color:{CYAN}'>{esc(item.get('technique_id', ''))}</span>"
                        f"{badge('Candidate · hypothesis', CYAN)}</div>"
                        f"<div style='color:{TEXT};font-weight:700;margin-top:6px'>{esc(item.get('technique_name', ''))}</div>"
                        f"<div class='gk-muted'>{esc(item.get('tactic', ''))}</div>"
                        f"<div class='gk-k' style='margin-top:10px'>Evidence required to confirm</div>"
                        f"<div class='gk-v'>{esc(item.get('required_evidence', 'Not specified'))}</div></div>")
        else:
            empty_state("No candidate techniques recorded", "")

    with card("mitreEvidence"):
        section("Evidence review", "One entry per reviewed traffic group.")
        if not reviewed:
            empty_state("No evidence review entries", "")
        for item in reviewed:
            status_key = str(item.get("mapping_status", "not_reviewed"))
            title = f"{item.get('threat_type', 'Review')} · {item.get('indicator', '')} · {STATUS_STYLE.get(status_key, (status_key, ''))[0]}"
            with st.expander(title):
                html_block(f"<div style='margin-bottom:8px'>{status_badge(status_key)}</div>"
                           f"<div class='gk-notice' style='color:{TEXT};border-color:{BORDER};background:{SURFACE_2}'>"
                           f"<b>Evidence reason.</b> {esc(item.get('reason', 'No reason recorded.'))}</div>")
                kv_card("Supporting information", item, [
                    "threat_type", "indicator", "indicator_type", "port", "match_type", "evidence_source",
                    "detection_count", "connection_state", "observed_orig_bytes", "observed_resp_bytes", "mitre_techniques"])

    render_week4_report()


def render_week4_report():
    week4, status = load_json(MITRE_WEEK4_PATH)
    if status != "ok" or not isinstance(week4, dict):
        return
    with st.expander("Week 4 scanning-candidate report (separate evidence file, not used by the datasets above)"):
        notice("warn", "This report comes from a different evidence set than the PCAP Ganna review above. "
                       "It is shown separately and is never merged with it. Every group is <b>candidate only</b>.")
        candidates = week4.get("candidate_techniques")
        kpi_row([
            ("Wazuh alerts", f"{week4['total_wazuh_alerts']:,}" if isinstance(week4.get("total_wazuh_alerts"), int) else "—", "in this report", CYAN),
            ("Scanning groups", week4.get("scanning_candidate_groups", "—"), "candidate groups", VIOLET),
            ("Alerts linked to candidate", f"{week4['alerts_associated_with_T1595']:,}" if isinstance(week4.get("alerts_associated_with_T1595"), int) else "—", ", ".join(map(str, candidates)) if isinstance(candidates, list) else "", "#F2D35E"),
            ("Confirmed techniques", week4.get("confirmed_techniques", "—"), "per this report", TEAL),
        ])
        for key in ("dataset", "mapping_policy"):
            if week4.get(key):
                st.caption(f"{label(key)}: {week4[key]}")
        groups = [g for g in as_list(week4.get("groups")) if isinstance(g, dict)]
        if groups:
            frame = pd.DataFrame([{k: v for k, v in g.items() if k != "match_ids"} for g in groups])
            if "alert_count" in frame.columns:
                frame = frame.sort_values("alert_count", ascending=False)
            st.caption(f"Top groups by alert count (showing up to 25 of {len(frame)}; match ID lists omitted)")
            show_table(pretty(frame.head(25)))


# ----------------------------------------------------------- Risk Analysis ---
def page_risk(ctx):
    df = ctx["df"]
    notice("warn", "<b>Investigation priority, not proof of compromise.</b> A risk score ranks which detections to examine first. "
                   "It does not establish that a compromise, payload execution or successful C2 occurred.")
    if not has_risk(df):
        empty_state("The selected dataset has no risk-scored detections",
                    "Choose “PCAP Ganna · scored case” or “Synthetic lab · validation” in the sidebar to explore scoring.")
        render_methodology()
        return

    scores = df["risk_score"].dropna()
    kpi_row([
        ("Average score", f"{scores.mean():.1f}", "of 100", CYAN),
        ("Maximum score", f"{int(scores.max())}", "highest priority in view", RISK_COLORS["High"]),
        ("Scored records", f"{len(scores):,}", "detections with a score", TEAL),
        ("High / Critical", f"{level_count(df, 'High') + level_count(df, 'Critical'):,}", "needs review first", RISK_COLORS["Critical"]),
    ])

    left, right = st.columns(2)
    with left:
        with card("riskDist"):
            section("Risk distribution", "Detections per risk level.")
            rc = risk_counts(df)
            fig = go.Figure(go.Bar(x=rc["Risk Level"], y=rc["Count"], marker=dict(color=[RISK_COLORS[x] for x in rc["Risk Level"]]),
                                   text=rc["Count"], textposition="outside", cliponaxis=False, textfont=dict(color=TEXT_2)))
            style_fig(fig, height=280, legend=False)
            fig.update_yaxes(title="Detections")
            show_chart(fig, "risk_dist")
    with right:
        with card("riskHist"):
            section("Score distribution", "Histogram of normalized risk scores.")
            fig = px.histogram(df.dropna(subset=["risk_score"]), x="risk_score", nbins=10, color_discrete_sequence=[TEAL])
            style_fig(fig, height=280, legend=False)
            fig.update_xaxes(title="Risk score")
            fig.update_yaxes(title="Detections")
            show_chart(fig, "risk_hist")

    with card("riskPriority"):
        section("Priority detections", "Highest score first. Select a row to read the score explanation.")
        ranked = df.dropna(subset=["risk_score"]).sort_values("risk_score", ascending=False).reset_index(drop=True)
        columns = [c for c in ["indicator", "risk_score", "risk_level", "threat_type", "match_type", "evidence_source",
                               "conn_state", "orig_bytes", "resp_bytes"] if c in ranked.columns]
        view = pretty(ranked[columns])
        event = show_table(view, select=True, key="risk_table", config=table_config(view.columns))
    position = pick_row(ranked, event, "risk", lambda r: f"{r.get('indicator', 'Detection')} · {r.get('risk_score', '')}")
    if position is not None:
        risk_assessment_panel(ranked.iloc[position].to_dict())
    render_methodology()


def render_methodology():
    """Scoring methodology exactly as documented by the existing implementation."""
    rows = [
        ("Confidence", "90–100", 30), ("Confidence", "75–89", 24), ("Confidence", "50–74", 16), ("Confidence", "1–49", 8),
        ("Threat classification", "payload_delivery", 12), ("Threat classification", "botnet_cc", 10),
        ("Threat classification", "malware", 10), ("Threat classification", "credential_theft", 10),
        ("Threat classification", "phishing", 8),
        ("Match type", "EXACT_IP_PORT", 20), ("Match type", "URL_IP_PORT_MATCH", 18), ("Match type", "EXACT_DOMAIN", 15),
        ("Match type", "EXACT_IP", 14), ("Match type", "SUBDOMAIN", 12),
        ("Network evidence", "DNS observation", 5), ("Network evidence", "Connection with observed bytes", 15),
        ("Network evidence", "S0 or no response", 0),
    ]
    with card("methodology"):
        section("Scoring methodology", "Confidence, threat classification, match type and observed network evidence contribute to a "
                                       "normalized score. Maximum raw score: 77.")
        body, last = "", None
        for factor, condition, points in rows:
            head = f"<div class='gk-k' style='color:{TEAL};font-weight:700'>{esc(factor)}</div>" if factor != last else "<div></div>"
            last = factor
            body += f"{head}<div class='gk-v'>{esc(condition)} &nbsp;<span class='mono' style='color:{CYAN}'>+{points}</span></div>"
        html_block(f"<div class='gk-kv' style='grid-template-columns:200px 1fr'>{body}</div>")
        st.caption("Points are taken from the existing scoring implementation documented in app.py; GAK does not alter the model. "
                   "A raw score of 56 of 77 corresponds to a normalized score of 73.")


# -------------------------------------------------------- Wazuh Integration ---
def page_wazuh(ctx):
    alerts, parse_errors, alerts_status = load_jsonl(WAZUH_ALERTS_PATH)
    enriched, enriched_status = load_json(WAZUH_ENRICHED_PATH)
    mapping, _ = load_json(MITRE_MAPPING_PATH)
    enriched = as_dict(enriched)
    mapping = as_dict(mapping)

    reviews = {str(item.get("match_id")): as_dict(item.get("mitre_review"))
               for item in as_list(enriched.get("alerts")) if isinstance(item, dict) and item.get("match_id")}
    soc = build_wazuh_rows(alerts, reviews)

    confirmed_ids = set()
    for review in reviews.values():
        confirmed_ids.update(str(x) for x in as_list(review.get("confirmed_techniques")))
    candidates = [c for c in as_list(mapping.get("candidate_techniques")) if isinstance(c, dict)]

    notice("warn", "<b>Offline evidence mode.</b> This page reads Wazuh alerts that were exported from a Wazuh Manager test and saved "
                   "locally. GAK does not hold a live connection to any Wazuh Manager and does not query it.")
    if alerts_status == "missing":
        notice("danger", f"<b>Missing Wazuh alerts evidence:</b> <span class='mono'>{esc(WAZUH_ALERTS_PATH)}</span>")
    elif alerts_status != "ok":
        notice("danger", f"<b>Wazuh alerts file could not be read</b> ({esc(alerts_status)}).")
    else:
        notice("ok", f"Loaded <b>{len(alerts):,}</b> exported Wazuh alert(s) from local evidence.")
    if enriched_status == "missing":
        notice("info", "MITRE enrichment file not found. Per-alert MITRE reviews will show as <b>not reviewed</b>.")
    elif enriched_status != "ok":
        notice("danger", f"MITRE enrichment file could not be read ({esc(enriched_status)}).")
    if parse_errors:
        notice("warn", f"Skipped <b>{parse_errors}</b> invalid JSONL record(s).")

    reviewed_n = int((soc["MITRE Review"] != "not_reviewed").sum()) if not soc.empty else 0
    scored_n = int(soc["Risk Score"].notna().sum()) if not soc.empty else 0
    unique_n = int(soc[soc["Match ID"] != ""]["Match ID"].nunique()) if not soc.empty else 0
    steps = [("1", "IOC Matching", f"{unique_n:,} unique matches"), ("2", "Risk Scoring", f"{scored_n:,} scored alerts"),
             ("3", "Wazuh Alerts", f"{len(alerts):,} exported alerts"), ("4", "MITRE Evidence Review", f"{reviewed_n:,} reviewed · {len(confirmed_ids)} confirmed")]
    html_block("<div class='gk-pipe'>" + "".join(
        f"<div class='gk-step'><div class='n'>STEP {n}</div><div class='t'>{esc(t)}</div><div class='c'>{esc(c)}</div></div>"
        for n, t, c in steps) + "</div>")

    kpi_row([
        ("Wazuh alerts", f"{len(alerts):,}", "exported, offline", CYAN),
        ("Unique IOC matches", f"{unique_n:,}", "distinct match IDs", TEAL),
        ("High-risk alerts", f"{int((soc['Risk Level'] == 'High').sum()) if not soc.empty else 0:,}", "risk level High", RISK_COLORS["High"]),
        ("MITRE reviews", f"{reviewed_n:,}", "alerts with a review", VIOLET),
        ("Confirmed MITRE IDs", f"{len(confirmed_ids):,}", "evidence-supported", TEAL),
    ])

    if soc.empty:
        empty_state("No exported alerts to display", f"Copy the evidence files into {WAZUH_DIR}/ and press Reload.")
    else:
        visible = render_wazuh_table(soc)
        render_wazuh_charts(soc)
        if not visible.empty:
            render_wazuh_investigation(visible, soc, alerts)

    render_wazuh_mitre(mapping, candidates, confirmed_ids, soc, reviewed_n)
    render_wazuh_ioc_summary()
    render_wazuh_evidence()


def render_wazuh_table(soc: pd.DataFrame) -> pd.DataFrame:
    with card("wzFilters"):
        section("Wazuh alerts", "Filter exported alerts by rule, risk level and MITRE review status.")
        f1, f2, f3, f4 = st.columns([1.1, 1.1, 1.3, 2])
        with f1:
            rules = sorted(soc["Rule ID"].dropna().astype(str).unique())
            chosen_rules = st.multiselect("Wazuh rule", rules, default=rules)
        with f2:
            risks = sorted(soc["Risk Level"].dropna().astype(str).unique())
            chosen_risks = st.multiselect("Risk level", risks, default=risks)
        with f3:
            statuses = sorted(soc["MITRE Review"].dropna().astype(str).unique())
            chosen_status = st.multiselect("MITRE review", statuses, default=statuses)
        with f4:
            term = st.text_input("Search", placeholder="IOC, IP, match ID or threat", key="soc_search")
        visible = soc[soc["Rule ID"].isin(chosen_rules) & soc["Risk Level"].astype(str).isin(chosen_risks)
                      & soc["MITRE Review"].astype(str).isin(chosen_status)].copy()
        if term:
            searchable = [c for c in visible.columns if c != "_idx"]
            mask = visible[searchable].astype(str).apply(
                lambda col: col.str.contains(term, case=False, regex=False, na=False)).any(axis=1)
            visible = visible[mask]
        visible = visible.reset_index(drop=True)

    with card("wzTable"):
        section("Alerts", f"Showing {len(visible):,} of {len(soc):,} exported alerts. Select a row to investigate.")
        primary = ["Wazuh Time", "Match ID", "Indicator", "IOC Source", "Threat Type", "Risk Score", "Risk Level",
                   "Rule ID", "Alert Level", "MITRE Review"]
        if visible.empty:
            empty_state("No alerts match the current filters", "")
        else:
            config = None
            try:
                config = {"Risk Score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d")}
            except Exception:
                pass
            st.session_state["_wz_event"] = show_table(visible[primary], select=True, key="wz_table", config=config)
            _stretch_call(st.download_button, "⇩ Export filtered alerts (CSV)",
                          data=visible.drop(columns=["_idx"]).to_csv(index=False).encode("utf-8-sig"),
                          file_name="wazuh_ioc_mitre_filtered.csv", mime="text/csv")
    return visible


def render_wazuh_charts(soc: pd.DataFrame):
    left, right = st.columns(2)
    with left:
        with card("wzRuleChart"):
            section("Alerts by Wazuh rule")
            counts = soc["Rule ID"].value_counts().rename_axis("Rule ID").reset_index(name="Alerts")
            fig = go.Figure(go.Bar(x=counts["Rule ID"].astype(str), y=counts["Alerts"], marker=dict(color=TEAL),
                                   text=counts["Alerts"], textposition="outside", cliponaxis=False, textfont=dict(color=TEXT_2)))
            style_fig(fig, height=260, legend=False)
            fig.update_xaxes(title="Rule ID", type="category")
            fig.update_yaxes(title="Alerts")
            show_chart(fig, "wz_rules")
    with right:
        with card("wzRiskChart"):
            section("Alert risk distribution")
            levels = soc["Risk Level"].replace("", "Unscored").value_counts()
            colors = [RISK_COLORS.get(name, TEXT_2) for name in levels.index]
            show_chart(donut(levels.index, levels.values, colors, str(len(soc))), "wz_risk")


def render_wazuh_investigation(visible: pd.DataFrame, soc: pd.DataFrame, alerts: list):
    event = st.session_state.get("_wz_event")
    position = pick_row(visible, event, "wz", lambda r: f"{r['Match ID']} | {r['Indicator']} | Rule {r['Rule ID']}")
    if position is None:
        return
    row = visible.iloc[position]
    original = alerts[int(row["_idx"])]
    data = as_dict(original.get("data"))
    rule = as_dict(original.get("rule"))
    cleaned = {k: clean(v) for k, v in data.items()}
    for key in NUMERIC_COLUMNS:
        if key in cleaned and cleaned[key] is not None:
            number = to_number(cleaned[key])
            cleaned[key] = number if number is not None else cleaned[key]

    html_block(f"<div class='gk-sec' style='margin-top:6px'>Alert investigation</div>"
               f"<div style='display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:4px 0 12px 0'>"
               f"<span class='mono' style='font-size:20px;color:{TEXT}'>{esc(row['Indicator'])}</span>"
               f"{risk_badge(row['Risk Level']) if row['Risk Level'] else ''}{badge('Rule ' + str(row['Rule ID']), CYAN)}"
               f"{status_badge(row['MITRE Review'])}</div>")
    a, b = st.columns(2)
    with a:
        kv_card("1 · IOC information", cleaned, ["match_id", "indicator", "ioc_value", "indicator_type", "source",
                                                 "confidence", "threat_type", "malware", "match_type", "ioc_first_seen"])
        kv_card("2 · Network evidence", cleaned, ["evidence_source", "src_ip", "dst_ip", "port", "protocol", "domain",
                                                  "uid", "conn_state", "orig_bytes", "resp_bytes"])
    with b:
        rule_record = {"id": rule.get("id"), "level": rule.get("level"), "description": rule.get("description"),
                       "groups": sorted(set(as_list(rule.get("groups")))), "fired_times": rule.get("firedtimes"),
                       "agent": as_dict(original.get("agent")).get("name"), "manager": as_dict(original.get("manager")).get("name"),
                       "wazuh_time": original.get("timestamp"), "location": original.get("location")}
        kv_card("3 · Wazuh rule", rule_record, ["id", "level", "description", "groups", "fired_times", "agent", "manager", "wazuh_time", "location"])
        reason = row["MITRE Reason"]
        confirmed = row["Confirmed MITRE IDs"]
        body = (f"<div style='margin-bottom:8px'>{status_badge(row['MITRE Review'])}</div>"
                f"<div class='gk-v'>{esc(reason) if reason else 'No per-alert review loaded.'}</div>"
                f"<div class='gk-muted' style='margin-top:10px'>"
                f"{('Confirmed technique IDs: ' + esc(confirmed)) if confirmed else 'No confirmed ATT&CK technique is attributed to this alert.'}</div>")
        html_block(f"<div class='gk-card'><div class='gk-sec'>5 · MITRE evidence review</div><div style='height:8px'></div>{body}</div>")
    risk_assessment_panel(cleaned)


def render_wazuh_mitre(mapping, candidates, confirmed_ids, soc, reviewed_n):
    with card("wzMitre"):
        section("MITRE correlation", "Candidate techniques are investigation hypotheses, not confirmed detections.")
        summary = as_dict(mapping.get("summary"))
        kpi_row([
            ("Reviewed detections", summary.get("total_detections_reviewed", "—"), "mapping file", CYAN),
            ("Candidate techniques", len(candidates), "global, not per alert", VIOLET),
            ("Confirmed techniques", summary.get("confirmed_techniques", len(confirmed_ids)), "evidence-supported", TEAL),
        ])
        if candidates:
            show_table(pretty(pd.DataFrame(candidates)))
            st.caption("Candidates are not assigned to individual alerts; each lists the evidence still required.")
        if not soc.empty:
            reasons = (soc[soc["MITRE Reason"] != ""].groupby(["Threat Type", "MITRE Review", "MITRE Reason"]).size()
                       .reset_index(name="Alerts").sort_values("Alerts", ascending=False))
            if not reasons.empty:
                st.markdown("**Evidence review reasons**")
                show_table(reasons)
        reviewed_groups = [g for g in as_list(mapping.get("detections_reviewed")) if isinstance(g, dict)]
        if reviewed_groups:
            with st.expander("MITRE reviewed traffic groups"):
                show_table(pretty(pd.DataFrame(reviewed_groups)))


def render_wazuh_ioc_summary():
    ioc = ioc_overview()
    with card("wzIoc"):
        section("IOC database summary", "Local SQLite IOC database. This is not a live threat feed.")
        if ioc["total"] is None:
            empty_state("IOC database unavailable", ioc["error"] or "")
            return
        c1, c2 = st.columns([1, 2])
        with c1:
            html_block(kpi_html("Total IOC records", f"{ioc['total']:,}", "in SQLite", TEAL))
        with c2:
            if ioc["sources"] is not None and not ioc["sources"].empty:
                show_table(ioc["sources"].rename(columns={"source": "Source", "count": "Records"}))


def render_wazuh_evidence():
    with card("wzEvidence"):
        section("Integration evidence & configuration", "Saved snapshots and configuration copied from the Wazuh test setup.")
        files = [("Exported alerts", WAZUH_ALERTS_PATH), ("MITRE enriched alerts", WAZUH_ENRICHED_PATH),
                 ("MITRE mapping", MITRE_MAPPING_PATH), ("Manager status snapshot", WAZUH_MANAGER_STATUS_PATH),
                 ("Archived events", WAZUH_ARCHIVED_PATH)] + [(t, p) for t, p in WAZUH_CONFIG_FILES]
        rows = []
        for title, rel in files:
            path = ROOT / rel
            exists = path.exists()
            rows.append({
                "Evidence": title, "Path": rel, "Status": "Found" if exists else "Missing",
                "Last modified": datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M") if exists else "—",
            })
        show_table(pd.DataFrame(rows))

        status_text = load_text(WAZUH_MANAGER_STATUS_PATH)
        with st.expander("Wazuh Manager status (saved snapshot, not live)"):
            if status_text is None:
                st.caption(f"File not found: {WAZUH_MANAGER_STATUS_PATH}")
            else:
                active = next((ln.strip() for ln in status_text.splitlines() if ln.strip().startswith("Active:")), None)
                if active:
                    st.caption(f"Snapshot line: {active}")
                st.code(status_text[:4000])

        archived = load_text(WAZUH_ARCHIVED_PATH)
        count = sum(bool(line.strip()) for line in archived.splitlines()) if archived is not None else None
        st.caption(f"Archived synthetic test events (saved snapshot): {count if count is not None else 'not available'}")

        for title, rel in WAZUH_CONFIG_FILES:
            with st.expander(title):
                text = load_text(rel)
                if text is None:
                    st.caption(f"File not found: {rel}")
                else:
                    st.code(text, language="xml")


# =============================================================================
# 10. FOOTER AND ENTRY POINT
# =============================================================================
def render_footer():
    html_block(f"<div style='margin-top:26px;padding-top:12px;border-top:1px solid {BORDER};display:flex;justify-content:space-between;"
               f"flex-wrap:wrap;gap:8px;color:{TEXT_2};font-size:11px'>"
               f"<span>◈ GAK · THREAT INTELLIGENCE &amp; DETECTION PLATFORM · v{APP_VERSION}</span>"
               f"<span>LOCAL PROJECT DATA · INVESTIGATION PRIORITY ≠ PROOF OF COMPROMISE</span></div>")


PAGE_RENDERERS = {
    "overview": page_overview,
    "detections": page_detections,
    "ioc": page_ioc,
    "mitre": page_mitre,
    "risk": page_risk,
    "wazuh": page_wazuh,
}


def main():
    dataset_name, cfg = render_sidebar()
    df, status = load_dataset(cfg)
    ctx = {"name": dataset_name, "cfg": cfg, "df": df, "status": status}
    render_header(ctx)
    try:
        PAGE_RENDERERS[st.session_state["page"]](ctx)
    except Exception as exc:  # show a readable error instead of a raw traceback wall
        st.error(f"This page hit an unexpected error: {exc}")
        st.exception(exc)
    render_footer()


main()
