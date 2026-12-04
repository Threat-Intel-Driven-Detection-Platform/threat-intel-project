
import importlib.util
from collections import Counter
from .workspace import get_project_root


def score_upload(detections, connections=None):
    path = get_project_root() / "risk_scoring" / "engine_week4_v3.py"

    spec = importlib.util.spec_from_file_location("risk_engine_v3", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load risk engine: {path}")

    engine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(engine)

    normalized = []
    for detection in detections:
        item = dict(detection)
        source = str(
            item.get("evidence_log")
            or item.get("evidence_source")
            or ""
        ).strip().lower()

        if source in ("conn.log", "zeek conn.log"):
            item["evidence_log"] = "conn.log"
        elif source in ("dns.log", "zeek dns.log"):
            item["evidence_log"] = "dns.log"

        normalized.append(item)

    return engine.score_detections(normalized, connections or [])


def risk_summary(rows):
    counts = Counter(x.get("risk_level", "Unscored") for x in rows)
    scores = [
        x["risk_score"] for x in rows
        if isinstance(x.get("risk_score"), (int, float))
    ]

    return {
        "total_scored": len(scores),
        "distribution": dict(counts),
        "average_score": round(sum(scores) / len(scores), 2)
        if scores else None
    }
