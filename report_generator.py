import json
from html import escape
from datetime import datetime, timezone
from collections import Counter


def safe(value):
    if value is None:
        value = "Unknown"
    return escape(str(value))


def json_block(value):
    return "<pre>" + escape(
        json.dumps(
            value,
            indent=2,
            ensure_ascii=False,
            default=str
        )
    ) + "</pre>"


def generate_report(
    dataset_name,
    records,
    coverage=None,
    metadata=None,
    summary=None,
    synthetic=False
):

    coverage = coverage or {}
    metadata = metadata or {}
    summary = summary or {}

    unique = {
        (
            str(d.get("ioc_type") or d.get("indicator_type")),
            str(d.get("ioc") or d.get("ioc_value") or d.get("indicator"))
        )
        for d in records
        if d.get("ioc") or d.get("ioc_value") or d.get("indicator")
    }

    risk_levels = Counter(
        str(d.get("risk_level") or "Not scored")
        for d in records
    )

    match_types = Counter(
        str(d.get("match_type") or "Unknown")
        for d in records
    )

    generated = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S UTC")

    html = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SENTINEL Security Investigation Report</title>

<style>
body {
    font-family: Arial, sans-serif;
    color: #17232d;
    background: #edf2f5;
    margin: 0;
    padding: 30px;
}

main {
    max-width: 1100px;
    margin: auto;
    background: white;
    padding: 35px;
}

header {
    background: #101820;
    color: white;
    padding: 28px;
    border-bottom: 5px solid #20b6a5;
}

h2 {
    color: #137d76;
    border-bottom: 1px solid #d5dfe4;
    padding-bottom: 8px;
}

.metric {
    display: inline-block;
    padding: 18px;
    margin: 6px;
    background: #eef7f6;
    border: 1px solid #c9dfdc;
    min-width: 140px;
}

.metric strong {
    display: block;
    font-size: 28px;
}

.warning {
    background: #fff2cd;
    padding: 15px;
    border-left: 4px solid #d69a16;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    table-layout: fixed;
}

th, td {
    padding: 9px;
    border: 1px solid #ccd7de;
    text-align: left;
    overflow-wrap: anywhere;
}

th {
    background: #14232c;
    color: white;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #f1f5f7;
    padding: 15px;
    font-size: 12px;
}

footer {
    margin-top: 30px;
    color: #61707b;
    font-size: 12px;
}

@media print {
    body {
        padding: 0;
        background: white;
    }

    main {
        padding: 0;
    }

    tr {
        break-inside: avoid;
    }
}
</style>
</head>

<body>
<main>

<header>
<h1>SENTINEL</h1>
<h2 style="color:white">
Security Investigation Report
</h2>
<p>Threat Intelligence Driven Detection Platform</p>
</header>
"""

    html += "<h2>1. Investigation Details</h2>"

    html += "<p>Dataset: " + safe(dataset_name) + "</p>"
    html += "<p>Generated: " + safe(generated) + "</p>"

    if synthetic:
        html += """
<div class="warning">
SYNTHETIC VALIDATION DATA.
These findings are test results, not real-world attacks.
</div>
"""

    if metadata:
        html += json_block(metadata)
    else:
        html += "<p>Capture metadata is unavailable.</p>"

    html += "<h2>2. Executive Summary</h2>"

    metrics = {
        "Detection Records": len(records),
        "Unique IOC Type/Value Pairs": len(unique),
        "Low Risk": risk_levels.get("Low", 0),
        "Medium Risk": risk_levels.get("Medium", 0),
        "High Risk": risk_levels.get("High", 0),
        "Critical Risk": risk_levels.get("Critical", 0),
        "Not Scored": risk_levels.get("Not scored", 0)
    }

    for label, value in metrics.items():
        html += (
            '<div class="metric">'
            + safe(label)
            + "<strong>"
            + f"{value:,}"
            + "</strong></div>"
        )

    html += """
<p>IOC correlation provides investigation leads.
A match does not establish successful compromise.</p>

<h2>3. Analysis Methodology</h2>

<p>The platform uses offline network capture analysis,
Zeek telemetry, threat intelligence correlation,
and evidence-aware risk assessment.</p>

<p>Available analysis stages and results depend on
the selected dataset.</p>
"""

    html += "<h2>4. Detection Coverage</h2>"

    if coverage:
        html += json_block(coverage)
    else:
        html += "<p>Dataset-specific coverage is unavailable.</p>"

    html += "<h2>5. Detection Findings</h2>"

    html += json_block(dict(match_types))

    html += """
<p>The following table contains up to 200 detection
records. Download the complete detection JSON for
the full investigation dataset.</p>

<table>
<tr>
<th>IOC</th>
<th>Source</th>
<th>Match Type</th>
<th>Evidence</th>
<th>Risk</th>
<th>Match ID</th>
</tr>
"""

    for d in records[:200]:

        values = [
            d.get("ioc") or d.get("ioc_value") or d.get("indicator"),
            d.get("source") or d.get("ioc_source"),
            d.get("match_type"),
            str(d.get("evidence_source", "Unknown"))
            + " / Line "
            + str(d.get("evidence_line", "Unknown")),
            str(d.get("risk_score", "N/A"))
            + " / "
            + str(d.get("risk_level", "Not scored")),
            d.get("match_id")
        ]

        html += "<tr>"

        for value in values:
            html += "<td>" + safe(value) + "</td>"

        html += "</tr>"

    html += "</table>"

    html += "<h2>6. Risk Assessment and Network Evidence</h2>"

    html += json_block(dict(risk_levels))

    html += """
<p>Threat intelligence confidence, network evidence
strength and investigation priority are separate concepts.</p>
"""

    for d in records[:5]:

        html += "<h3>Detection Evidence</h3>"

        fields = [
            "match_id",
            "ioc",
            "ioc_value",
            "indicator",
            "timestamp",
            "confidence",
            "matched_field",
            "evidence_source",
            "evidence_line",
            "uid",
            "src_ip",
            "dst_ip",
            "conn_state",
            "orig_bytes",
            "resp_bytes",
            "risk_score",
            "risk_level",
            "risk_score_details",
            "threat_intelligence_confidence",
            "network_evidence_strength",
            "investigation_priority",
            "analyst_explanation"
        ]

        html += json_block({
            k: d[k]
            for k in fields
            if k in d
        })

    html += "<h2>7. MITRE ATT&CK Context</h2>"

    html += "<p>" + safe(
        summary.get(
            "mitre_status",
            "Dataset-specific MITRE review not included."
        )
    ) + "</p>"

    html += """
<p>IOC matches alone are insufficient to confirm
MITRE ATT&CK techniques.</p>
"""

    html += "<h2>8. Wazuh Integration Status</h2>"

    html += "<p>" + safe(
        summary.get(
            "wazuh_status",
            "Live ingestion status is not verified by this report."
        )
    ) + "</p>"

    html += "<h2>9. Known Limitations</h2><ul>"

    limitations = [
        "IOC matching does not confirm compromise.",
        "Missing telemetry may prevent IOC types from being checked.",
        "Risk scores are investigation-priority indicators.",
        "Synthetic and real-world datasets must remain separate.",
        "Saved results do not establish current Wazuh Manager status."
    ]

    limitations += summary.get("limitations", [])

    for item in dict.fromkeys(limitations):
        html += "<li>" + safe(item) + "</li>"

    html += """
</ul>

<h2>10. Investigation Recommendations</h2>

<ul>
<li>Review original Zeek evidence and matched fields.</li>
<li>Verify IOC provenance and available confidence.</li>
<li>Inspect connection state and observed traffic bytes.</li>
<li>Correlate network findings with endpoint telemetry.</li>
<li>Escalate findings only when supported by evidence.</li>
</ul>

<footer>
SENTINEL | Threat Intelligence Driven Detection Platform
<br>
Investigation priority is not proof of compromise.
</footer>

</main>
</body>
</html>
"""

    return html.encode("utf-8")
