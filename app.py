import json
import sqlite3
from pathlib import Path
from collections import Counter

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "threat_intel.db"

st.set_page_config(
    page_title="Threat Intel | Security Operations",
    page_icon="Γùê",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------- Theme ----------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
:root { --bg:#080d12; --panel:#101820; --panel2:#131e27; --line:#22313b;
        --muted:#82939d; --text:#e8f0f2; --teal:#20d6bd; --cyan:#45b9e8; }
html, body, [class*="css"] { font-family:Inter, sans-serif; }
.stApp { background: radial-gradient(ellipse at 50% -20%, #142831 0%, #080d12 52%); color:var(--text); }
header[data-testid="stHeader"] { background:transparent; }
.block-container { padding-top:1.4rem; padding-bottom:2.5rem; max-width:1600px; }
section[data-testid="stSidebar"] { background:#0b1218; border-right:1px solid #1c2b34; }
section[data-testid="stSidebar"] .block-container { padding-top:1.5rem; }
h1,h2,h3 { color:#edf5f6 !important; letter-spacing:-.035em; }
p, label, .stMarkdown { color:#c5d1d5; }
div[data-testid="stMetric"] { background:linear-gradient(145deg,#14212a,#101820);
  border:1px solid #263943; border-radius:14px; padding:17px 18px; }
div[data-testid="stMetricLabel"] { color:#8fa3ab; }
div[data-testid="stMetricValue"] { color:#effafa; font-weight:700; }
div[data-testid="stMetricDelta"] { color:#20d6bd; }
.panel { background:linear-gradient(145deg,rgba(20,31,40,.96),rgba(13,21,28,.96));
  border:1px solid #23343e; border-radius:15px; padding:18px 20px; margin-bottom:14px; }
.eyebrow { color:#20d6bd; text-transform:uppercase; font-size:10px; letter-spacing:.16em; font-weight:800; }
.subtle { color:#82939d; font-size:12px; }
.status { display:inline-block; padding:5px 10px; border-radius:99px; font-size:11px;
  font-weight:700; background:#15372f; color:#54e2bf; border:1px solid #226454; }
.warning { background:#392c18; color:#f2c66d; border:1px solid #73552a; }
div[data-testid="stDataFrame"] { border:1px solid #263943; border-radius:12px; overflow:hidden; }
.stButton>button { border-radius:9px; border:1px solid #2a4850; background:#12252b; color:#c8f7ed; }
.stButton>button:hover { border-color:#20d6bd; color:white; }
div[role="radiogroup"] label { background:#101a22; padding:9px 12px; border-radius:9px; margin:3px; }
hr { border-color:#23343e; }
[data-testid="stPlotlyChart"] { background:transparent; }

div[data-testid="stMetricValue"] {
    font-size: 25px !important;
}

div[data-testid="stMetricValue"] > div {
    font-size: 25px !important;
    white-space: normal !important;
    overflow: visible !important;
    text-overflow: clip !important;
}

div[data-testid="stMetricLabel"] p {
    white-space: normal !important;
    overflow: visible !important;
    text-overflow: clip !important;
}

</style>
""", unsafe_allow_html=True)

COLORS = {"Critical":"#ff5364","High":"#ff9d4d","Medium":"#f2d35e","Low":"#20d6bd"}
PLOT = dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#c5d1d5", family="Inter"), margin=dict(l=10,r=10,t=35,b=10))

def load_json(rel, default=None):
    p = ROOT / rel
    if not p.exists():
        return default if default is not None else []
    try:
        with p.open(encoding="utf-8-sig") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default if default is not None else []

def load_ioc_count():
    try:
        with sqlite3.connect(str(DB_PATH)) as con:
            return con.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
    except Exception:
        return 0

def records_frame(records):
    return pd.DataFrame(records) if records else pd.DataFrame()

def risk_counts(df):
    if df.empty or "risk_level" not in df:
        return pd.DataFrame({"Risk Level": [], "Count": []})
    order = ["Critical","High","Medium","Low"]
    counts = df["risk_level"].value_counts()
    return pd.DataFrame({"Risk Level":order, "Count":[int(counts.get(x,0)) for x in order]})

# All data sources are intentionally kept separate; synthetic validation is never
# presented as production/real detections.
DATASETS = {

    "Week 4 - Synthetic Validation": {
        "path": "results/person3-week4/handover/risk/person3-risk-week4-v3.json",
        "scored": True,
        "note": "Person 3 Week 4 synthetic validation. Not real-world attacks.",
        "synthetic": True,
    },

    "Unified Final - Real PCAP": {
        "path": "results/unified/final-db-test/risk_scored_detections.json",
        "scored": True,
        "note": "Final PCAP dataset reported by the Unified Detection Engine. IOC correlation is not proof of compromise.",
        "synthetic": False,
    },
    "Production ┬╖ official output": {
        "path":"results/detections.json", "scored":False,
        "note":"Official Week 2 output. The supplied project currently contains zero real IOC matches in this dataset.",
        "synthetic":False,
    },
    "PCAP Ganna ┬╖ scored case": {
        "path":"results/zeek-real-test/pcap_ganna/scored_detections.json", "scored":True,
        "note":"15 detections from the supplied PCAP Ganna test, scored and joined to Zeek connection evidence. All matched connections are S0.",
        "synthetic":False,
    },
    "Synthetic lab ┬╖ validation": {
        "path":"results/scored_synthetic_detections.json", "scored":True,
        "note":"Synthetic test data used to validate matching and scoring. Do not report these as real incidents.",
        "synthetic":True,
    },
    "MTA case ┬╖ case validation": {
        "path":"results/zeek-real-test/mta-2025-01-22/detections-case-validation.json", "scored":False,
        "note":"19 case-specific IOC matches retained for validation. Risk scoring is not included in this file.",
        "synthetic":False,
    },
}


# ---------- Dynamic Analysis Datasets ----------

runs_root = ROOT / "analysis_runs"

if runs_root.exists():

    for run_dir in sorted(runs_root.iterdir(), reverse=True):

        if not run_dir.is_dir():
            continue

        meta_path = run_dir / "metadata.json"
        results = run_dir / "pipeline_results"

        scored_path = results / "risk_scored_detections.json"
        summary_path = results / "analysis_summary.json"
        coverage_path = results / "coverage.json"

        if not all(
            p.is_file() for p in [
                meta_path,
                scored_path,
                summary_path,
                coverage_path
            ]
        ):
            continue

        try:

            metadata = json.loads(
                meta_path.read_text(encoding="utf-8-sig")
            )

            summary = json.loads(
                summary_path.read_text(encoding="utf-8-sig")
            )

            if metadata.get("status") != "completed":
                continue

            classification = metadata.get(
                "classification", "Unclassified Capture"
            )

            label = (
                f"Upload - {classification} - {run_dir.name}"
            )

            DATASETS[label] = {
                "path": str(scored_path.relative_to(ROOT)),
                "coverage_path": str(coverage_path.relative_to(ROOT)),
                "summary_path": str(summary_path.relative_to(ROOT)),
                "run_id": run_dir.name,
                "dataset": summary.get("dataset"),
                "scored": True,
                "synthetic": classification == "Synthetic Validation",
                "note": (
                    "User-uploaded capture. Classification: "
                    + classification
                    + ". Classification is user supplied."
                )
            }

        except (OSError, ValueError, TypeError):
            continue


# ---------- Sidebar ----------
with st.sidebar:
    st.markdown("<div style='font-size:27px;font-weight:800;color:#eaf7f6'>Γùê SENTINEL<span style='color:#20d6bd'>.</span></div><div class='subtle'>THREAT INTELLIGENCE PLATFORM</div>", unsafe_allow_html=True)
    st.markdown("---")
    page = st.radio("WORKSPACE", ["Overview","PCAP Upload","Detection Alerts","IOC Inventory","Detection Coverage","MITRE Mapping","Risk Analysis","Wazuh Integration","Security Reports"], label_visibility="visible")
    st.markdown("---")
    st.markdown("<div class='eyebrow'>DATA CONTEXT</div>", unsafe_allow_html=True)
    dataset_name = st.selectbox("Detection dataset", list(DATASETS.keys()), index=list(DATASETS.keys()).index("Unified Final - Real PCAP"))
    cfg = DATASETS[dataset_name]
    detections = load_json(cfg["path"], [])
    df = records_frame(detections)
    field_aliases = {
        "indicator": "ioc",
        "indicator_type": "ioc_type",
        "dataset_label": "dataset",
        "ioc_value": "ioc",
    }

    for target, original in field_aliases.items():
        if original in df.columns:
            if target not in df.columns:
                df[target] = df[original]
            else:
                df[target] = df[target].fillna(df[original])
    if cfg["synthetic"]:
        st.markdown("<span class='status warning'>SYNTHETIC DATA</span>", unsafe_allow_html=True)
    else:
        st.markdown("<span class='status'>PROJECT DATA</span>", unsafe_allow_html=True)
    st.caption(cfg["note"])
    st.markdown("---")
    st.caption("Local / on-prem data view ┬╖ No external telemetry is sent")

ioc_count = load_ioc_count()
risk_df = df if "risk_level" in df.columns else pd.DataFrame()
critical = int((risk_df.get("risk_level", pd.Series(dtype=str)) == "Critical").sum()) if not risk_df.empty else 0
high = int((risk_df.get("risk_level", pd.Series(dtype=str)) == "High").sum()) if not risk_df.empty else 0

# ---------- Header ----------
left, right = st.columns([3,1])
with left:
    st.markdown("<div class='eyebrow'>SECURITY OPERATIONS CENTER / THREAT INTELLIGENCE</div>", unsafe_allow_html=True)
    st.title(page)
    st.caption("Unified visibility across IOC intelligence, network detections, risk prioritization and response integration.")
with right:
    st.markdown("<div style='text-align:right;padding-top:20px'><span class='status'>ΓùÅ LOCAL DATA</span><br><span class='subtle'>Threat Intel Driven Detection</span></div>", unsafe_allow_html=True)

if cfg["synthetic"]:
    st.warning("Synthetic validation dataset selected ΓÇö these events are for testing only, not real-world incidents.")
elif dataset_name.startswith("Production") and len(df) == 0:
    st.info("No real detections are present in the official output. This is consistent with the project README: the captured traffic and IOC feed cover different time periods.")

# ---------- Overview ----------
if page == "Overview":
    st.markdown("<div class='panel'><span class='eyebrow'>PLATFORM SNAPSHOT</span><br><span class='subtle'>Metrics are calculated from the selected detection dataset and the local IOC database.</span></div>", unsafe_allow_html=True)

    unique_iocs = 0

    if not df.empty and {"indicator_type", "indicator"}.issubset(df.columns):
        unique_iocs = len(
            df[["indicator_type", "indicator"]]
            .dropna()
            .drop_duplicates()
        )

    c1, c2, c3 = st.columns(3)

    c1.metric("IOC Database Records", f"{ioc_count:,}")
    c2.metric("Unique IOC Type/Value Pairs", f"{unique_iocs:,}")
    c3.metric("Detection Records", f"{len(df):,}")

    c4, c5, c6 = st.columns(3)

    c4.metric("Low Risk", int((df["risk_level"] == "Low").sum()) if "risk_level" in df else "N/A")
    c5.metric("Medium Risk", int((df["risk_level"] == "Medium").sum()) if "risk_level" in df else "N/A")
    c6.metric("High Risk", high if "risk_level" in df else "N/A")
    a,b = st.columns([1.1,1.45])
    with a:
        st.markdown("<div class='panel'><span class='eyebrow'>RISK DISTRIBUTION</span></div>", unsafe_allow_html=True)
        if "risk_level" in df and len(df):
            rc = risk_counts(df)
            fig = px.pie(rc, names="Risk Level", values="Count", hole=.68,
                         color="Risk Level", color_discrete_map=COLORS)
            fig.update_traces(textposition="inside", textinfo="percent+label", marker=dict(line=dict(color="#101820",width=3)))
            fig.update_layout(**PLOT, showlegend=False, height=300, annotations=[dict(text=str(len(df)),x=.5,y=.5,font_size=26,showarrow=False,font_color="#edf5f6")])
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown("<div style='height:260px;display:grid;place-items:center;color:#82939d'>No scored detections in this dataset</div>", unsafe_allow_html=True)
    with b:
        st.markdown("<div class='panel'><span class='eyebrow'>DETECTION ACTIVITY</span></div>", unsafe_allow_html=True)
        if len(df) and "indicator_type" in df:
            typ = df["indicator_type"].fillna("unknown").value_counts().rename_axis("Type").reset_index(name="Count")
            fig = px.bar(typ, x="Type", y="Count", color="Type", color_discrete_sequence=["#20d6bd","#45b9e8","#ff9d4d","#9c8cff"])
            fig.update_layout(**PLOT, height=300, showlegend=False, xaxis_title="", yaxis_title="Detections")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown("<div style='height:260px;display:grid;place-items:center;color:#82939d'>No detection activity to chart</div>", unsafe_allow_html=True)
    a,b = st.columns(2)
    with a:
        st.markdown("<div class='panel'><span class='eyebrow'>LATEST DETECTIONS</span></div>", unsafe_allow_html=True)
        if len(df):
            cols=[c for c in ["timestamp","indicator","indicator_type","risk_score","risk_level","source"] if c in df]
            st.dataframe(df[cols].head(7), use_container_width=True, hide_index=True)
        else: st.caption("No records available.")
    with b:
        st.markdown("<div class='panel'><span class='eyebrow'>INTELLIGENCE SOURCES</span></div>", unsafe_allow_html=True)
        if DB_PATH.exists():
            try:
                with sqlite3.connect(str(DB_PATH)) as con:
                    src=pd.read_sql_query("SELECT source, COUNT(*) AS records FROM iocs GROUP BY source ORDER BY records DESC",con)
                fig=px.bar(src,x="records",y="source",orientation="h",text="records",color_discrete_sequence=["#20d6bd"])
                fig.update_layout(**PLOT,height=260,xaxis_title="IOC records",yaxis_title="")
                st.plotly_chart(fig,use_container_width=True)
            except Exception: st.caption("Could not read IOC source breakdown.")
        else: st.caption("IOC database not found.")

# ---------- Detection Alerts ----------


elif page == "PCAP Upload":

    import hashlib
    import uuid
    from datetime import datetime, timezone

    st.subheader("PCAP Network Analysis")

    st.caption(
        "Upload a network capture for offline security analysis."
    )

    uploaded = st.file_uploader(
        "Upload PCAP or PCAPNG",
        type=["pcap", "pcapng"]
    )

    if uploaded is not None:

        data = uploaded.getvalue()

        valid_headers = {
            bytes.fromhex("d4c3b2a1"),
            bytes.fromhex("a1b2c3d4"),
            bytes.fromhex("4d3cb2a1"),
            bytes.fromhex("a1b23c4d"),
            bytes.fromhex("0a0d0d0a")
        }

        valid = (
            len(data) >= 24
            and data[:4] in valid_headers
        )

        a, b = st.columns(2)

        a.metric(
            "File Size",
            f"{len(data) / 1024:.2f} KB"
        )

        b.metric(
            "Header Validation",
            "Passed" if valid else "Failed"
        )

        st.write("**File Name:**", uploaded.name)

        st.write("**SHA256:**")
        st.code(hashlib.sha256(data).hexdigest())

        if not valid:

            st.error(
                "Invalid or unsupported capture header."
            )

        else:

            st.success("PCAP header validation passed.")

            st.caption(
                "Full capture validation will be performed by Zeek."
            )

            dataset_type = st.selectbox(
                "Capture Classification",
                [
                    "Unclassified Capture",
                    "Real PCAP",
                    "Synthetic Validation",
                    "Case Validation"
                ]
            )

            if st.button("Prepare Capture", type="primary"):

                run_id = uuid.uuid4().hex[:12]

                run_dir = ROOT / "analysis_runs" / run_id
                run_dir.mkdir(parents=True, exist_ok=False)

                suffix = Path(uploaded.name).suffix.lower()

                if suffix not in {".pcap", ".pcapng"}:
                    suffix = ".pcap"

                capture = run_dir / ("capture" + suffix)

                capture.write_bytes(data)

                metadata = {
                    "run_id": run_id,
                    "original_filename": uploaded.name,
                    "capture_file": capture.name,
                    "classification": dataset_type,
                    "size_bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "created_at": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "status": "prepared"
                }

                (run_dir / "metadata.json").write_text(
                    json.dumps(metadata, indent=2),
                    encoding="utf-8"
                )

                st.session_state["prepared_run"] = str(run_dir)


        if valid and st.session_state.get("prepared_run"):

            from pipeline_controller import run_analysis

            prepared = Path(
                st.session_state["prepared_run"]
            )

            metadata = load_json(
                str(prepared / "metadata.json"), {}
            )

            if metadata.get("sha256") != hashlib.sha256(data).hexdigest():

                st.warning(
                    "Prepare the currently uploaded capture first."
                )

            elif metadata.get("classification") != dataset_type:

                st.warning(
                    "Capture classification changed. Prepare capture again."
                )

            else:

                st.markdown("### Prepared Analysis")

                st.code(str(prepared))

                status = metadata.get("status", "unknown")

                st.write("**Analysis Status:**", status)

                summary_path = (
                    prepared / "pipeline_results" /
                    "analysis_summary.json"
                )

                if status == "prepared":

                    if st.button(
                        "Run Analysis",
                        type="primary",
                        key="run_pipeline_button"
                    ):

                        progress_box = st.empty()

                        try:

                            with st.spinner(
                                "Processing network capture..."
                            ):

                                run_analysis(
                                    prepared,
                                    progress_box.info
                                )

                            st.rerun()

                        except Exception as exc:

                            st.error(
                                f"Analysis failed: {exc}"
                            )

                elif status == "completed":

                    st.success(
                        "Analysis completed successfully."
                    )

                elif status == "failed":

                    st.error(
                        metadata.get("error") or
                        "Analysis failed."
                    )

                    st.info(
                        "Prepare a new capture before retrying."
                    )

                if status == "completed" and summary_path.exists():

                    summary = json.loads(
                        summary_path.read_text(
                            encoding="utf-8-sig"
                        )
                    )

                    st.markdown("### Analysis Results")

                    a, b = st.columns(2)

                    a.metric(
                        "Detection Events",
                        summary["detection_events"]
                    )

                    b.metric(
                        "Unique Matched IOCs",
                        summary["unique_matched_iocs"]
                    )

                    c, d = st.columns(2)

                    c.metric(
                        "Scored Records",
                        summary["scored_records"]
                    )

                    coverage = summary.get(
                        "coverage_percent"
                    )

                    d.metric(
                        "Detection Coverage",
                        f"{coverage:.4f}%"
                        if coverage is not None
                        else "N/A"
                    )

                    st.write(
                        "**Dataset:**",
                        summary["dataset"]
                    )

                    st.write(
                        "**Classification:**",
                        summary["classification"]
                    )

                    st.markdown("### MITRE and Wazuh Status")

                    st.write(
                        "**MITRE:**",
                        summary["mitre_status"]
                    )

                    st.write(
                        "**Wazuh:**",
                        summary["wazuh_status"]
                    )

                    st.markdown("### Known Limitations")

                    for limitation in summary.get(
                        "limitations", []
                    ):

                        st.warning(limitation)

                    scored_path = (
                        prepared / "pipeline_results" /
                        "risk_scored_detections.json"
                    )

                    if scored_path.exists():

                        records = json.loads(
                            scored_path.read_text(
                                encoding="utf-8-sig"
                            )
                        )

                        st.markdown("### Detection Findings")

                        results_df = pd.DataFrame(records)

                        if not results_df.empty:

                            columns = [
                                "match_id",
                                "ioc",
                                "ioc_type",
                                "match_type",
                                "matched_field",
                                "evidence_source",
                                "evidence_line",
                                "risk_score",
                                "risk_level"
                            ]

                            available = [
                                col for col in columns
                                if col in results_df.columns
                            ]

                            st.dataframe(
                                results_df[available],
                                use_container_width=True,
                                hide_index=True
                            )

                            selected = st.selectbox(
                                "Inspect Detection",
                                list(range(len(records)))
                            )

                            st.json(records[selected])

                        else:

                            st.info("No IOC matches found.")

                        st.download_button(
                            "Download Analysis Results",
                            scored_path.read_bytes(),
                            file_name="risk_scored_detections.json",
                            mime="application/json"
                        )

                    st.download_button(
                        "Download Analysis Summary",
                        summary_path.read_bytes(),
                        file_name="analysis_summary.json",
                        mime="application/json"
                    )

    else:

        st.info("Upload a capture file to begin.")


elif page == "Detection Alerts":
    st.subheader("Detection Findings")

    if df.empty:
        st.info("No detections in the selected dataset.")
    else:
        unique_count = 0

        if {"indicator_type", "indicator"}.issubset(df.columns):
            unique_count = len(
                df[["indicator_type", "indicator"]]
                .dropna()
                .drop_duplicates()
            )

        a, b = st.columns(2)
        a.metric("Unique IOC Type/Value Pairs", f"{unique_count:,}")
        b.metric("Detection Records", f"{len(df):,}")

        st.caption("Unique indicators and detection records are counted separately.")

        filtered = df.copy()

        fields = {
            "indicator_type": "IOC Type",
            "risk_level": "Risk Level",
            "source": "Threat Source",
            "match_type": "Match Type"
        }

        for field, label in fields.items():
            if field in filtered.columns:
                options = sorted(
                    filtered[field].dropna().astype(str).unique()
                )

                selected = st.multiselect(
                    label, options, default=options
                )

                if options:
                    filtered = filtered[
                        filtered[field].astype(str).isin(selected)
                    ]

        search = st.text_input(
            "Search IOC, IP, UID or Match ID"
        )

        if search:
            mask = filtered.astype(str).apply(
                lambda col: col.str.contains(
                    search, case=False, regex=False, na=False
                )
            ).any(axis=1)

            filtered = filtered[mask]

        if "timestamp" in filtered.columns:
            raw = filtered["timestamp"]
            numeric = pd.to_numeric(raw, errors="coerce")

            dates = pd.to_datetime(
                numeric, unit="s", utc=True, errors="coerce"
            )

            other_dates = pd.to_datetime(
                raw.where(numeric.isna()),
                utc=True,
                errors="coerce"
            )

            filtered["timestamp_utc"] = (
                dates.fillna(other_dates)
                .dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            )

        st.caption(f"{len(filtered):,} matching records")

        columns = [
            "timestamp_utc",
            "indicator",
            "indicator_type",
            "source",
            "match_type",
            "matched_field",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "conn_state",
            "evidence_source",
            "evidence_line",
            "risk_score",
            "risk_level",
            "uid",
            "match_id"
        ]

        available = [
            c for c in columns if c in filtered.columns
        ]

        st.dataframe(
            filtered[available],
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Filtered Detections (CSV)",
            filtered[available].to_csv(index=False),
            file_name="detection_findings.csv",
            mime="text/csv"
        )

        if not filtered.empty:
            st.markdown("### Inspect Detection Evidence")

            selected = st.selectbox(
                "Select Detection Record",
                filtered.index.tolist(),
                format_func=lambda i: (
                    str(filtered.loc[i].get("indicator", ""))
                    + " | "
                    + str(filtered.loc[i].get("match_id", i))
                )
            )

            record = filtered.loc[selected].to_dict()

            st.json(record)

        st.info(
            "IOC correlation indicates an investigation lead, "
            "not confirmed compromise."
        )

# ---------- IOC Inventory ----------
elif page == "IOC Inventory":

    st.subheader("Threat Intelligence Inventory")

    try:
        with sqlite3.connect(
            DB_PATH.as_uri() + "?mode=ro", uri=True
        ) as con:

            original_count = con.execute(
                "SELECT COUNT(*) FROM iocs"
            ).fetchone()[0]

            derived_count = con.execute(
                "SELECT COUNT(*) FROM derived_observables"
            ).fetchone()[0]

            source_count = con.execute(
                "SELECT COUNT(DISTINCT source) FROM iocs"
            ).fetchone()[0]

            missing_confidence = con.execute(
                "SELECT COUNT(*) FROM iocs WHERE confidence IS NULL"
            ).fetchone()[0]

        a, b = st.columns(2)
        a.metric("Original IOC Records", f"{original_count:,}")
        b.metric("Derived Observables", f"{derived_count:,}")

        c, d = st.columns(2)
        c.metric("Intelligence Sources", source_count)
        d.metric("Unknown Confidence", f"{missing_confidence:,}")

        st.caption(
            "Original IOCs and derived observables are counted "
            "separately. Derived values are not new original IOCs."
        )

    except Exception as exc:
        st.error(f"Inventory statistics unavailable: {exc}")

    st.markdown("### Derived Observable Inventory")

    derived = load_json("data/url_derived_observables.json", [])

    if isinstance(derived, list) and derived:

        derived_df = pd.DataFrame(derived)

        st.caption(
            f"Derived JSON records: {len(derived_df):,}"
        )

        if "observable_type" in derived_df.columns:

            counts = (
                derived_df["observable_type"]
                .value_counts()
                .rename_axis("Observable Type")
                .reset_index(name="Count")
            )

            fig = px.bar(
                counts,
                x="Observable Type",
                y="Count",
                color_discrete_sequence=["#20d6bd"],
                title="Derived Observables by Type"
            )

            fig.update_layout(**PLOT)
            st.plotly_chart(fig, use_container_width=True)

            types = ["All"] + sorted(
                derived_df["observable_type"]
                .dropna().astype(str).unique().tolist()
            )

            selected_type = st.selectbox(
                "Derived Observable Type", types
            )

            if selected_type != "All":
                derived_df = derived_df[
                    derived_df["observable_type"] == selected_type
                ]

        search_derived = st.text_input(
            "Search Derived Observable",
            key="derived_search"
        )

        if search_derived and "observable" in derived_df:
            derived_df = derived_df[
                derived_df["observable"].astype(str).str.contains(
                    search_derived,
                    case=False,
                    regex=False,
                    na=False
                )
            ]

        columns = [
            "observable_id",
            "observable",
            "observable_type",
            "original_ioc",
            "original_ioc_ref",
            "source",
            "confidence"
        ]

        available = [
            c for c in columns if c in derived_df.columns
        ]

        st.caption(
            f"{len(derived_df):,} matching derived records. "
            "Showing up to 500."
        )

        st.dataframe(
            derived_df[available].head(500),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.warning("Derived observable data is unavailable.")

    st.markdown("### Data Quality")

    quality = load_json(
        "results/unified/final-db-test/coverage.json", {}
    )

    if quality.get("dataset") == "REAL_PCAP_2026_11_25_FINAL":

        cov = quality.get("coverage", {})

        st.caption(
            "Validation statistics from the saved Unified Final run."
        )

        a, b, c = st.columns(3)

        a.metric(
            "Invalid IOCs",
            cov.get("invalid", "N/A")
        )

        b.metric(
            "Unsupported IOCs",
            cov.get("unsupported", "N/A")
        )

        c.metric(
            "Checked IOCs",
            f"{cov['checked']:,}" if "checked" in cov else "N/A"
        )

    else:
        st.info("Final-run validation report unavailable.")

    st.info(
        "Unknown confidence is preserved as unknown. "
        "Derived host or IP evidence is not a full URL match. "
        "Unsupported indicators are not necessarily invalid."
    )

    st.divider()
    st.markdown("### Original IOC Distribution and Search")


    st.markdown("<div class='panel'><span class='eyebrow'>THREAT INTELLIGENCE STORE</span><br><span class='subtle'>Search the project's SQLite IOC database.</span></div>",unsafe_allow_html=True)
    if not DB_PATH.exists(): st.error("data/threat_intel.db was not found.")
    else:
        try:
            with sqlite3.connect(str(DB_PATH)) as con:
                counts=pd.read_sql_query("SELECT ioc_type, COUNT(*) AS count FROM iocs GROUP BY ioc_type ORDER BY count DESC",con)
                sources=pd.read_sql_query("SELECT source, COUNT(*) AS count FROM iocs GROUP BY source ORDER BY count DESC",con)
            a,b=st.columns(2)
            with a:
                st.markdown("**IOC types**")
                fig=px.pie(counts,names="ioc_type",values="count",hole=.65,color_discrete_sequence=["#20d6bd","#45b9e8","#ff9d4d","#9c8cff","#f2d35e"])
                fig.update_layout(**PLOT,height=280)
                st.plotly_chart(fig,use_container_width=True)
            with b:
                st.markdown("**Feed contribution**")
                fig=px.bar(sources,x="source",y="count",color_discrete_sequence=["#20d6bd"])
                fig.update_layout(**PLOT,height=280,xaxis_title="",yaxis_title="IOC records")
                st.plotly_chart(fig,use_container_width=True)
            term=st.text_input("Search IOC value",placeholder="Domain, IP, URL or hash")
            type_opts=["All"]+counts["ioc_type"].astype(str).tolist()
            selected_type=st.selectbox("IOC type",type_opts)
            query="SELECT ioc, ioc_type, source, threat_type, malware, confidence, first_seen, last_seen FROM iocs"
            params=[]; where=[]
            if term: where.append("ioc LIKE ?"); params.append("%"+term+"%")
            if selected_type!="All": where.append("ioc_type = ?"); params.append(selected_type)
            if where: query+=" WHERE "+" AND ".join(where)
            query+=" ORDER BY confidence DESC LIMIT 500"
            with sqlite3.connect(str(DB_PATH)) as con:
                result=pd.read_sql_query(query,con,params=params)
            st.caption(f"Showing {len(result)} records (maximum 500 per query)")
            st.dataframe(result,use_container_width=True,hide_index=True)
        except Exception as e: st.error(f"IOC database query failed: {e}")

# ---------- MITRE ----------

elif page == "Detection Coverage":
    st.subheader("IOC Detection Coverage")

    coverage_path = cfg.get("coverage_path")

    if dataset_name == "Unified Final - Real PCAP":
        coverage_path = "results/unified/final-db-test/coverage.json"

    if not coverage_path:
        st.info("No coverage report available for the selected dataset.")
    else:
        report = load_json(coverage_path, {})

        if not report or "coverage" not in report:
            st.error("Coverage report is missing or invalid.")
        elif report.get("dataset") != cfg.get("dataset", "REAL_PCAP_2026_11_25_FINAL"):
            st.error("Coverage dataset does not match the selected dataset.")
        else:
            cov = report["coverage"]

            st.caption("Dataset: " + report["dataset"])

            a, b, c = st.columns(3)
            a.metric("Total IOCs", f"{cov['total']:,}")
            b.metric("Checked IOCs", f"{cov['checked']:,}")
            c.metric("Matched IOCs", f"{cov['matched']:,}")

            d, e, f = st.columns(3)
            d.metric("Unmatched", f"{cov['unmatched']:,}")
            e.metric("Unsupported", f"{cov['unsupported']:,}")
            f.metric("Invalid", f"{cov['invalid']:,}")

            coverage_pct = report["coverage_percent"]
            match_pct = report["match_rate_percent"]


            g, h = st.columns(2)

            g.metric("No Telemetry", f"{cov.get('no_telemetry', 0):,}")

            h.metric(
                "Eligible Valid IOCs",
                f"{cov['total'] - cov.get('unsupported', 0) - cov.get('invalid', 0):,}"
            )

            st.markdown("### Overall Detection Coverage")
            st.metric("Coverage", f"{coverage_pct:.4f}%" if coverage_pct is not None else "N/A")
            st.progress(min(1.0, max(0.0, (coverage_pct or 0) / 100)))
            st.caption("Checked IOCs / Total original IOCs")

            st.metric("IOC Match Rate", f"{match_pct:.4f}%" if match_pct is not None else "N/A")
            st.caption("Matched IOCs / Checked IOCs")

            st.markdown("### Coverage by IOC Type")

            type_df = pd.DataFrame.from_dict(
                report["coverage_by_type"], orient="index"
            ).fillna(0)

            type_df.index.name = "IOC Type"
            type_df = type_df.reset_index()

            st.dataframe(
                type_df,
                use_container_width=True,
                hide_index=True
            )

            for field in ["checked", "unsupported", "invalid", "no_telemetry"]:
                if field not in type_df.columns:
                    type_df[field] = 0

            fig = px.bar(
                type_df,
                x="IOC Type",
                y=["checked", "unsupported", "invalid", "no_telemetry"],
                title="Detection Coverage by IOC Type",
                barmode="stack"
            )

            fig.update_layout(**PLOT)
            st.plotly_chart(fig, use_container_width=True)

            st.markdown("### Zeek Evidence Statistics")

            logs = report.get("log_records", {})
            st.dataframe(
                pd.DataFrame(list(logs.items()),
                             columns=["Zeek Log", "Records"]),
                use_container_width=True,
                hide_index=True
            )

            st.markdown("### Derived Observable Context")
            a, b = st.columns(2)
            a.metric("Context Associations",
                     report.get("context_associations", 0))
            b.metric("Unique Context Observables",
                     report.get("unique_context_observables", 0))

            st.caption("Derived context is not counted as a direct original IOC match.")

            st.info("IOC matches indicate investigation leads, not confirmed compromise.")


elif page == "MITRE Mapping":

    st.subheader("MITRE ATT&CK Evidence Review")

    st.caption("Selected dataset: " + dataset_name)

    st.info(
        "IOC matches alone do not confirm MITRE ATT&CK techniques."
    )

    if dataset_name == "Week 4 - Synthetic Validation":

        st.warning("Synthetic validation evidence only.")

        mapping = load_json(
            "results/person3-week4/handover/mitre/person3-mitre-week4.json",
            None
        )

        if mapping is None or not mapping:
            st.error("MITRE validation file unavailable.")

        else:
            st.success("Person 3 Week 4 MITRE review loaded.")

            if isinstance(mapping, dict):

                summary = mapping.get("summary", {})

                if summary:
                    st.markdown("### Mapping Summary")
                    st.json(summary)

            st.markdown("### MITRE Review Evidence")
            st.json(mapping)

    elif dataset_name == "Unified Final - Real PCAP":

        st.markdown("### Unified Final Dataset")

        st.metric("Detection Records", f"{len(df):,}")

        fields = [
            c for c in df.columns
            if "mitre" in c.lower()
            or "technique" in c.lower()
            or "mapping_status" in c.lower()
        ]

        if fields:

            columns = [
                c for c in ["match_id", "indicator"]
                if c in df.columns
            ] + fields

            st.dataframe(
                df[columns].head(500),
                use_container_width=True,
                hide_index=True
            )

        else:

            st.warning(
                "MITRE mapping is not available in the selected "
                "risk-scored detection file."
            )

        st.caption(
            "Missing MITRE evidence must not be interpreted "
            "as confirmed ATT&CK techniques."
        )

    elif dataset_name.startswith("PCAP Ganna"):

        mapping = load_json("mitre/mapping.json", {})

        st.caption("Saved PCAP Ganna mapping evidence.")

        if mapping:
            st.json(mapping)
        else:
            st.warning("Mapping file unavailable.")

    else:

        st.warning(
            "No verified dataset-specific MITRE review available."
        )

    st.markdown("### Mapping Interpretation")

    st.write("- Confirmed: supported by observed behavior.")
    st.write("- Candidate: requires additional evidence.")
    st.write("- Not confirmed: insufficient behavioral evidence.")
    st.write("- Unavailable: no verified mapping output loaded.")

elif page == "Risk Analysis":

    st.subheader("Explainable Risk Analysis")

    st.info(
        "Investigation priority is not proof of compromise."
    )

    if cfg["synthetic"]:
        st.warning(
            "Synthetic validation data. "
            "Do not interpret these results as real attacks."
        )

    if df.empty or "risk_score" not in df.columns:
        st.warning("Risk-scored detections are unavailable.")

    else:

        scores = pd.to_numeric(
            df["risk_score"], errors="coerce"
        )

        a, b, c = st.columns(3)

        a.metric("Scored Records", f"{scores.count():,}")

        b.metric(
            "Average Score",
            f"{scores.mean():.2f}" if scores.notna().any() else "N/A"
        )

        c.metric(
            "Maximum Score",
            f"{scores.max():.0f}" if scores.notna().any() else "N/A"
        )

        st.markdown("### Investigation Priority Distribution")

        if "risk_level" in df.columns:

            levels = df["risk_level"].fillna("Unknown")

            a, b, c = st.columns(3)

            a.metric("Low", f"{(levels == 'Low').sum():,}")
            b.metric("Medium", f"{(levels == 'Medium').sum():,}")
            c.metric("High", f"{(levels == 'High').sum():,}")

            distribution = (
                levels.value_counts()
                .rename_axis("Risk Level")
                .reset_index(name="Records")
            )

            fig = px.pie(
                distribution,
                names="Risk Level",
                values="Records",
                hole=0.55,
                color="Risk Level",
                color_discrete_map=COLORS
            )

            fig.update_layout(**PLOT)
            st.plotly_chart(fig, use_container_width=True)

        st.markdown("### Risk Score Distribution")

        fig = px.histogram(
            df,
            x="risk_score",
            nbins=15,
            color_discrete_sequence=["#20d6bd"]
        )

        fig.update_layout(**PLOT)
        st.plotly_chart(fig, use_container_width=True)

        st.markdown("### Investigation Queue")

        ranked = df.copy()

        ranked["_sort_score"] = scores

        ranked = ranked.sort_values(
            "_sort_score", ascending=False
        )

        columns = [
            "indicator",
            "indicator_type",
            "source",
            "risk_score",
            "risk_level",
            "match_type",
            "conn_state",
            "evidence_source",
            "match_id"
        ]

        available = [
            c for c in columns if c in ranked.columns
        ]

        st.dataframe(
            ranked[available].head(500),
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            "Showing up to 500 highest-priority records."
        )

        st.markdown("### Inspect Risk Assessment")

        selected = st.selectbox(
            "Select Detection",
            ranked.index.tolist(),
            format_func=lambda i: (
                str(ranked.loc[i].get(
                    "indicator",
                    ranked.loc[i].get("ioc", "Unknown")
                ))
                + " | "
                + str(ranked.loc[i].get("match_id", i))
            )
        )

        record = ranked.loc[selected].to_dict()

        details = record.get("risk_score_details", {})

        if not isinstance(details, dict):
            details = {}

        confidence = record.get("confidence")

        if confidence is None or pd.isna(confidence):
            confidence = "Unknown"

        evidence = record.get(
            "network_evidence_strength",
            details.get("network_evidence_strength")
        )

        if evidence is None:
            evidence = "Not explicitly classified"

        st.markdown("### Risk Components")

        a, b, c = st.columns(3)

        a.metric(
            "Investigation Priority",
            str(record.get("risk_score", "N/A"))
        )

        b.metric(
            "Threat Confidence",
            str(confidence)
        )

        c.metric(
            "Network Evidence Points",
            str(details.get(
                "network_evidence_points", "N/A"
            ))
        )

        st.write(
            "**Network Evidence Strength:**",
            evidence
        )

        st.write(
            "**Risk Level:**",
            record.get("risk_level", "Unknown")
        )

        st.write(
            "**Match ID:**",
            record.get("match_id", "Unknown")
        )

        st.markdown("### Network Evidence")

        evidence_fields = [
            "evidence_source",
            "evidence_line",
            "matched_field",
            "match_type",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "conn_state",
            "orig_bytes",
            "resp_bytes",
            "uid"
        ]

        st.json({
            k: record.get(k)
            for k in evidence_fields
            if k in record
        })

        st.markdown("### Score Explanation")

        reasons = details.get("reasons", [])

        if reasons:
            for reason in reasons:
                st.write("- " + str(reason))
        else:
            st.caption(
                "Detailed scoring reasons are unavailable."
            )

        explanation = details.get(
            "interpretation",
            record.get("analyst_explanation")
        )

        if explanation:
            st.write(explanation)

        with st.expander("Full Risk Component Breakdown"):
            st.json(details)

        st.markdown("### Investigation Recommendations")

        recommendations = record.get(
            "investigation_recommendations",
            record.get("recommendations")
        )

        if recommendations:
            if isinstance(recommendations, list):
                for item in recommendations:
                    st.write("- " + str(item))
            else:
                st.write(recommendations)
        else:
            st.caption(
                "General analyst checklist, not engine-generated advice."
            )

            st.write("- Review the associated Zeek evidence.")
            st.write("- Check connection state and transferred bytes.")
            st.write("- Correlate related events with endpoint telemetry.")
            st.write("- Verify IOC confidence and threat context.")
            st.write("- Do not declare compromise without supporting evidence.")

        with st.expander("Complete Detection Record"):
            st.json(record)



elif page == "Security Reports":

    from report_generator import generate_report

    st.subheader("Security Investigation Report")

    st.caption("Selected dataset: " + dataset_name)

    if cfg["synthetic"]:
        st.warning(
            "Synthetic validation report. "
            "Not a real-world incident report."
        )

    coverage_path = cfg.get("coverage_path")

    if dataset_name == "Unified Final - Real PCAP":
        coverage_path = (
            "results/unified/final-db-test/coverage.json"
        )

    coverage = (
        load_json(coverage_path, {})
        if coverage_path else {}
    )

    summary = (
        load_json(cfg["summary_path"], {})
        if cfg.get("summary_path") else {}
    )

    metadata = {}

    if cfg.get("run_id"):

        metadata = load_json(
            f"analysis_runs/{cfg['run_id']}/metadata.json",
            {}
        )

    if dataset_name == "Week 4 - Synthetic Validation":

        summary["mitre_status"] = (
            "Person 3 saved validation: five detections reviewed; "
            "zero confirmed techniques and zero candidates."
        )

        summary["wazuh_status"] = (
            "Person 3 saved synthetic validation reports "
            "5/5 archived events and 5/5 generated alerts. "
            "This is not a new live test."
        )

    if dataset_name == "Unified Final - Real PCAP":

        summary["mitre_status"] = (
            "MITRE review is not available in the selected "
            "risk-scored detection file."
        )

        summary["wazuh_status"] = (
            "Local Wazuh JSONL outputs are available. "
            "Manager ingestion has not been verified."
        )

    if coverage and cfg.get("dataset"):

        if coverage.get("dataset") != cfg["dataset"]:

            st.error("Coverage dataset mismatch.")
            coverage = {}

    st.markdown("### Report Contents")

    for section in [
        "Investigation Details",
        "Executive Summary",
        "Analysis Methodology",
        "Detection Coverage",
        "Detection Findings",
        "Risk Assessment and Network Evidence",
        "MITRE ATT&CK Context",
        "Wazuh Integration Status",
        "Known Limitations",
        "Investigation Recommendations"
    ]:
        st.write("- " + section)

    st.metric("Detection Records", f"{len(detections):,}")

    report_bytes = generate_report(
        dataset_name=dataset_name,
        records=detections,
        coverage=coverage,
        metadata=metadata,
        summary=summary,
        synthetic=cfg["synthetic"]
    )

    st.download_button(
        "Download Security Investigation Report (HTML)",
        data=report_bytes,
        file_name="sentinel_security_report.html",
        mime="text/html",
        type="primary"
    )

    st.download_button(
        "Download Complete Detection Evidence (JSON)",
        data=json.dumps(
            detections,
            indent=2,
            ensure_ascii=False
        ).encode("utf-8"),
        file_name="complete_detection_evidence.json",
        mime="application/json"
    )

    st.info(
        "Open the downloaded HTML report in your browser. "
        "Press Ctrl+P and select Save as PDF."
    )


elif page == "Wazuh Integration":

    st.subheader("Wazuh Integration Status")

    st.caption("Selected dataset: " + dataset_name)

    if dataset_name == "Week 4 - Synthetic Validation":

        st.warning("Synthetic Week 4 validation only.")

        evidence = load_json(
            "results/person3-week4/handover/evidence/person3_wazuh_live_validation.json",
            None
        )

        if evidence:

            st.success(
                "Saved Person 3 Wazuh validation evidence loaded."
            )

            st.markdown("### Verified Validation Evidence")

            st.json(evidence)

        else:
            st.error("Wazuh validation evidence unavailable.")

        events_path = ROOT / (
            "results/person3-week4/handover/"
            "wazuh/person3-week4-wazuh-events.jsonl"
        )

        events = []
        errors = 0

        if events_path.exists():

            for line in events_path.read_text(
                encoding="utf-8-sig"
            ).splitlines():

                if not line.strip():
                    continue

                try:
                    event = json.loads(line)
                    if isinstance(event, dict):
                        events.append(event)
                    else:
                        errors += 1

                except json.JSONDecodeError:
                    errors += 1

            st.metric("Prepared Wazuh Events", len(events))

            if errors:
                st.warning(f"Invalid JSONL records: {errors}")

            st.dataframe(
                pd.DataFrame(events),
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "Download Week 4 Wazuh Events",
                events_path.read_bytes(),
                file_name=events_path.name,
                mime="application/x-ndjson"
            )

        else:
            st.warning("Week 4 event file unavailable.")

        st.caption(
            "Saved validation evidence, not a live Manager connection."
        )

    elif dataset_name == "Unified Final - Real PCAP":

        st.markdown("### Unified Wazuh Output")

        base = ROOT / "results/unified/final-db-test"

        files = [
            "wazuh_compatible.jsonl",
            "wazuh_detections.jsonl",
            "wazuh_final.jsonl",
            "wazuh_mitre.jsonl"
        ]

        rows = []

        for name in files:

            path = base / name

            rows.append({
                "Output File": name,
                "Available": path.exists(),
                "Status": (
                    "Local output available"
                    if path.exists()
                    else "Unavailable"
                )
            })

        st.dataframe(
            pd.DataFrame(rows),
            use_container_width=True,
            hide_index=True
        )

        selected_file = st.selectbox(
            "Inspect Wazuh Output",
            files
        )

        path = base / selected_file

        if path.exists():

            sample = []
            invalid = 0
            count = 0

            with path.open(encoding="utf-8-sig") as f:

                for line in f:

                    if not line.strip():
                        continue

                    try:
                        record = json.loads(line)

                        if not isinstance(record, dict):
                            invalid += 1
                            continue

                        count += 1

                        if len(sample) < 100:
                            sample.append(record)

                    except json.JSONDecodeError:
                        invalid += 1

            st.metric("Valid JSONL Records", f"{count:,}")

            if invalid:
                st.warning(f"Invalid records: {invalid}")

            st.caption("Preview of the first 100 records.")

            st.dataframe(
                pd.DataFrame(sample),
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "Export Wazuh JSONL",
                path.read_bytes(),
                file_name=selected_file,
                mime="application/x-ndjson"
            )

        st.warning(
            "Local event generation does not prove successful "
            "Wazuh Manager ingestion or alert generation."
        )

    elif dataset_name.startswith("PCAP Ganna"):
        st.markdown("<div class='panel'><span class='eyebrow'>SOC CORRELATION</span><br><b>IOC Matching ΓåÆ Risk Scoring ΓåÆ Wazuh Alerts ΓåÆ MITRE Evidence Review</b></div>", unsafe_allow_html=True)

        evidence_dir = ROOT / "wazuh" / "evidence" / "live_integration"
        alerts_path = evidence_dir / "ganna_pcap_wazuh_alerts.jsonl"
        enriched_path = evidence_dir / "ganna_mitre_enriched_alerts.json"
        mitre_path = ROOT / "mitre" / "mapping.json"

        st.caption("Offline evidence view. These are exported alerts from a Wazuh Manager test; this page does not query Ubuntu automatically.")
        if st.button("Reload local evidence", key="reload_soc_evidence"):
            st.rerun()

        def read_alerts_file(path):
            output = []
            errors = 0
            if not path.exists():
                return output, errors
            for lineno, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    if isinstance(record, dict):
                        output.append(record)
                    else:
                        errors += 1
                except json.JSONDecodeError:
                    errors += 1
            return output, errors

        alerts, parse_errors = read_alerts_file(alerts_path)
        enriched_report = load_json("wazuh/evidence/live_integration/ganna_mitre_enriched_alerts.json", {})
        mitre_mapping = load_json("mitre/mapping.json", {})
        if not isinstance(enriched_report, dict):
            enriched_report = {}
        if not isinstance(mitre_mapping, dict):
            mitre_mapping = {}

        reviews = {
            str(item.get("match_id")): item.get("mitre_review", {})
            for item in enriched_report.get("alerts", [])
            if isinstance(item, dict) and item.get("match_id")
        }
        rows = []
        for a in alerts:
            event = a.get("data") if isinstance(a.get("data"), dict) else {}
            rule = a.get("rule") if isinstance(a.get("rule"), dict) else {}
            match_id = str(event.get("match_id", ""))
            review = reviews.get(match_id, {})
            rows.append({
                "Match ID": match_id,
                "Wazuh Time": a.get("timestamp", ""),
                "Indicator": event.get("indicator", ""),
                "IOC Value": event.get("ioc_value", ""),
                "IOC Type": event.get("ioc_type", event.get("indicator_type", "")),
                "IOC Source": event.get("source", ""),
                "Confidence": event.get("confidence"),
                "Threat Type": event.get("threat_type", ""),
                "Match Type": event.get("match_type", ""),
                "Source IP": event.get("src_ip", ""),
                "Destination IP": event.get("dst_ip", ""),
                "Port": event.get("port"),
                "Connection State": event.get("conn_state", ""),
                "Risk Score": event.get("risk_score"),
                "Risk Level": event.get("risk_level", ""),
                "Rule ID": str(rule.get("id", "")),
                "Alert Level": rule.get("level"),
                "Rule Description": rule.get("description", ""),
                "MITRE Review": review.get("mapping_status", "not_reviewed"),
                "Confirmed MITRE IDs": ", ".join(map(str, review.get("confirmed_techniques", []))),
                "MITRE Reason": review.get("reason", ""),
            })
        soc_df = pd.DataFrame(rows)

        confirmed_ids = set()
        for item in reviews.values():
            if isinstance(item, dict):
                confirmed_ids.update(str(x) for x in item.get("confirmed_techniques", []))
        candidate_items = mitre_mapping.get("candidate_techniques", [])
        if not isinstance(candidate_items, list):
            candidate_items = []

        if alerts_path.exists():
            st.success(f"Loaded {len(alerts)} exported Wazuh alerts from local evidence.")
        else:
            st.warning(f"Missing Wazuh alerts evidence: {alerts_path}")
        if not enriched_path.exists():
            st.info("MITRE enrichment file not found. Per-alert MITRE reviews will show as not_reviewed.")
        if parse_errors:
            st.warning(f"Skipped {parse_errors} invalid JSONL records.")

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Wazuh Alerts", len(alerts))
        m2.metric("Unique IOC Matches", soc_df["Match ID"].nunique() if not soc_df.empty else 0)
        m3.metric("High Risk", int((soc_df["Risk Level"] == "High").sum()) if not soc_df.empty else 0)
        m4.metric("MITRE Reviews", int((soc_df["MITRE Review"] != "not_reviewed").sum()) if not soc_df.empty else 0)
        m5.metric("Confirmed MITRE IDs", len(confirmed_ids))

        st.markdown("### Wazuh Alerts + IOC Correlation")
        if soc_df.empty:
            st.info("No exported alerts to display. Copy the evidence files into wazuh/evidence/live_integration/.")
        else:
            f1, f2, f3 = st.columns(3)
            with f1:
                rules = sorted(soc_df["Rule ID"].dropna().astype(str).unique().tolist())
                selected_rules = st.multiselect("Wazuh rule", rules, default=rules)
            with f2:
                risks = sorted(soc_df["Risk Level"].dropna().astype(str).unique().tolist())
                selected_risks = st.multiselect("Risk level", risks, default=risks)
            with f3:
                statuses = sorted(soc_df["MITRE Review"].dropna().astype(str).unique().tolist())
                selected_statuses = st.multiselect("MITRE review", statuses, default=statuses)
            search = st.text_input("Find IOC / IP / match ID / threat", key="soc_search")
            visible = soc_df[
                soc_df["Rule ID"].isin(selected_rules)
                & soc_df["Risk Level"].isin(selected_risks)
                & soc_df["MITRE Review"].isin(selected_statuses)
            ].copy()
            if search:
                visible = visible[visible.astype(str).apply(lambda col: col.str.contains(search, case=False, regex=False, na=False)).any(axis=1)]
            st.caption(f"Showing {len(visible)} of {len(soc_df)} exported Wazuh alerts")
            primary = ["Wazuh Time", "Match ID", "Indicator", "IOC Source", "Threat Type", "Risk Score", "Risk Level", "Rule ID", "Alert Level", "MITRE Review"]
            st.dataframe(visible[primary], use_container_width=True, hide_index=True)
            st.download_button("Export filtered alerts (CSV)", data=visible.to_csv(index=False).encode("utf-8-sig"), file_name="wazuh_ioc_mitre_filtered.csv", mime="text/csv")

            l, r = st.columns(2)
            with l:
                counts = soc_df["Rule ID"].value_counts().rename_axis("Rule ID").reset_index(name="Alerts")
                st.plotly_chart(px.bar(counts, x="Rule ID", y="Alerts", title="Alerts by custom Wazuh rule"), use_container_width=True)
            with r:
                risk_counts_chart = soc_df["Risk Level"].value_counts().rename_axis("Risk Level").reset_index(name="Alerts")
                st.plotly_chart(px.pie(risk_counts_chart, names="Risk Level", values="Alerts", title="Alert risk distribution", color="Risk Level", color_discrete_map=COLORS), use_container_width=True)

            st.markdown("### Alert Details / Investigation")
            choices = visible.index.tolist()
            if choices:
                selected = st.selectbox("Select a Wazuh alert", choices, format_func=lambda i: f"{soc_df.loc[i, 'Match ID']} | {soc_df.loc[i, 'Indicator']} | Rule {soc_df.loc[i, 'Rule ID']}")
                original = alerts[int(selected)]
                data = original.get("data", {})
                row = soc_df.loc[selected]
                left, right = st.columns(2)
                with left:
                    st.markdown("**IOC & network evidence**")
                    st.json({k: data.get(k) for k in ("match_id", "indicator", "ioc_value", "indicator_type", "source", "confidence", "threat_type", "match_type", "src_ip", "dst_ip", "port", "conn_state", "orig_bytes", "resp_bytes")})
                with right:
                    st.markdown("**Wazuh rule & scoring**")
                    st.json({"rule": original.get("rule", {}), "risk_score": data.get("risk_score"), "risk_level": data.get("risk_level"), "risk_score_details": data.get("risk_score_details", {})})
                st.markdown("**MITRE evidence review for this alert**")
                st.write(f"Status: **{row['MITRE Review']}**")
                st.write(row["MITRE Reason"] or "No per-alert review loaded.")
                if row["Confirmed MITRE IDs"]:
                    st.write("Confirmed technique IDs:", row["Confirmed MITRE IDs"])
                else:
                    st.caption("No confirmed ATT&CK technique attributed to this alert.")

        st.markdown("### MITRE ATT&CK ΓÇö Evidence-aware Mapping")
        st.warning("Candidate techniques are investigation hypotheses, NOT confirmed detections. The reviewed S0 traffic has no observed response or transferred bytes.")
        s1, s2, s3 = st.columns(3)
        summary = mitre_mapping.get("summary", {})
        if not isinstance(summary, dict):
            summary = {}
        s1.metric("Reviewed detections (mapping file)", summary.get("total_detections_reviewed", 0))
        s2.metric("Candidate techniques", len(candidate_items))
        s3.metric("Confirmed techniques", summary.get("confirmed_techniques", 0))
        if candidate_items:
            st.markdown("**Candidates needing additional evidence (global, not assigned to individual alerts)**")
            st.dataframe(pd.DataFrame(candidate_items), use_container_width=True, hide_index=True)
        reviewed_groups = mitre_mapping.get("detections_reviewed", [])
        if reviewed_groups:
            with st.expander("MITRE reviewed traffic groups and evidence reasons"):
                st.dataframe(pd.DataFrame(reviewed_groups), use_container_width=True, hide_index=True)

        st.markdown("### IOC Inventory ΓÇö SQLite Backend")
        if DB_PATH.exists():
            try:
                with sqlite3.connect(str(DB_PATH)) as con:
                    total_iocs = con.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
                    source_counts = pd.read_sql_query("SELECT source, COUNT(*) AS count FROM iocs GROUP BY source ORDER BY count DESC", con)
                st.metric("Total IOC records in SQLite", int(total_iocs))
                st.dataframe(source_counts, use_container_width=True, hide_index=True)
                st.caption("For full IOC search by type/value, use the IOC Inventory page. This is the local project database, not a live threat feed.")
            except Exception as exc:
                st.error(f"Unable to query IOC database: {exc}")
        else:
            st.info("IOC database not found: data/threat_intel.db")

        st.markdown("### Integration evidence & configuration")
        manager_status = ROOT / "wazuh" / "evidence" / "manager_status.txt"
        if manager_status.exists():
            with st.expander("Wazuh Manager status (saved snapshot)"):
                st.code(manager_status.read_text(encoding="utf-8", errors="replace")[:4000])
        archived_path = ROOT / "wazuh" / "evidence" / "received_events.jsonl"
        st.caption(f"Archived synthetic test lines (saved snapshot): {sum(bool(x.strip()) for x in archived_path.read_text(encoding='utf-8', errors='replace').splitlines()) if archived_path.exists() else 'not available'}")
        for title, rel in [("Log collector snippet", "wazuh/config/localfile_snippet.xml"), ("Archives snippet", "wazuh/config/archives_snippet.xml"), ("Custom rules", "wazuh/rules/local_rules.xml")]:
            with st.expander(title):
                p = ROOT / rel
                if p.exists():
                    st.code(p.read_text(encoding="utf-8", errors="replace"), language="xml")
                else:
                    st.caption(f"File not found: {rel}")

    else:
        st.warning(
            "No verified Wazuh evidence for this dataset."
        )


st.markdown("---")
st.markdown("<div style='display:flex;justify-content:space-between;color:#71838c;font-size:11px'><span>Γùê SENTINEL ┬╖ THREAT INTEL DRIVEN DETECTION PLATFORM</span><span>LOCAL PROJECT DATA ┬╖ INVESTIGATION PRIORITY Γëá PROOF OF COMPROMISE</span></div>",unsafe_allow_html=True)
