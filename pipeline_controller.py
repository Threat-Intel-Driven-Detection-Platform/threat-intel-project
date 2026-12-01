import json
import sys
import subprocess
import hashlib
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent


def windows_to_wsl(path):
    path = Path(path).resolve()
    drive = path.drive.rstrip(":").lower()

    if not drive or len(drive) != 1:
        raise ValueError("Unsupported Windows path")

    relative = "/".join(path.parts[1:])

    return f"/mnt/{drive}/{relative}"


def execute(command, cwd, log_path):

    result = subprocess.run(
        command,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=1800
    )

    log_path.write_text(
        result.stdout + "\n" + result.stderr,
        encoding="utf-8"
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {result.stderr or result.stdout}"
        )

    return result.stdout


def run_analysis(run_dir, progress=None):

    run_dir = Path(run_dir).resolve()

    if run_dir.parent != (ROOT / "analysis_runs").resolve():
        raise ValueError("Invalid analysis directory")

    metadata_path = run_dir / "metadata.json"

    metadata = json.loads(
        metadata_path.read_text(encoding="utf-8-sig")
    )

    capture = run_dir / metadata["capture_file"]

    if not capture.is_file() or capture.resolve().parent != run_dir:
        raise ValueError("Invalid capture file")

    actual_hash = hashlib.sha256(
        capture.read_bytes()
    ).hexdigest()

    if actual_hash != metadata["sha256"]:
        raise ValueError("Capture integrity check failed")

    logs = run_dir / "pipeline_zeek_logs"
    output = run_dir / "pipeline_results"

    def update(message):

        if progress:
            progress(message)

    def save_status(status, error=None):

        metadata["status"] = status

        metadata["updated_at"] = datetime.now(
            timezone.utc
        ).isoformat()

        metadata["error"] = error

        metadata_path.write_text(
            json.dumps(metadata, indent=2),
            encoding="utf-8"
        )

    if logs.exists() or output.exists():
        raise RuntimeError(
            "Pipeline output already exists. Prepare a new capture."
        )

    try:

        logs.mkdir()
        output.mkdir()

        save_status("processing")

        classification = metadata.get(
            "classification", "Unclassified Capture"
        )

        dataset = (
            classification.upper().replace(" ", "_")
            + "_"
            + metadata["run_id"]
        )

        update("Stage 1/5: Running Zeek analysis")

        execute(
            [
                "wsl",
                "--cd",
                windows_to_wsl(logs),
                "--exec",
                "/opt/zeek/bin/zeek",
                "-r",
                windows_to_wsl(capture),
                "LogAscii::use_json=T",
                windows_to_wsl(ROOT / "file_hashing.zeek")
            ],
            ROOT,
            run_dir / "zeek_execution.log"
        )

        update("Stage 2/5: Running IOC matcher")

        execute(
            [
                sys.executable,
                str(ROOT / "network/unified_ioc_matcher.py"),
                "--iocs",
                str(ROOT / "data/threat_intel.db"),
                "--zeek-dir",
                str(logs),
                "--output-dir",
                str(output),
                "--dataset",
                dataset
            ],
            ROOT,
            run_dir / "matcher_execution.log"
        )

        update("Stage 3/5: Preparing risk evidence")

        connections = []

        conn_log = logs / "conn.log"

        if conn_log.exists():

            with conn_log.open(encoding="utf-8") as f:

                for line in f:

                    if line.strip():
                        connections.append(json.loads(line))

        conn_json = run_dir / "pipeline_connections.json"

        conn_json.write_text(
            json.dumps(connections, indent=2),
            encoding="utf-8"
        )

        detections = json.loads(
            (output / "detections.json").read_text(
                encoding="utf-8-sig"
            )
        )

        for record in detections:

            record.setdefault("ioc_value", record.get("ioc"))
            record.setdefault("indicator", record.get("ioc"))

            record.setdefault(
                "indicator_type",
                record.get("ioc_type")
            )

            record.setdefault(
                "dataset_label",
                record.get("dataset")
            )

        risk_input = output / "risk_input.json"

        risk_input.write_text(
            json.dumps(detections, indent=2),
            encoding="utf-8"
        )

        update("Stage 4/5: Running risk scoring")

        execute(
            [
                sys.executable,
                str(ROOT / "risk_scoring/engine_week4_v3.py"),
                "--input",
                str(risk_input),
                "--output",
                str(output / "risk_scored_detections.json"),
                "--connections",
                str(conn_json)
            ],
            ROOT,
            run_dir / "risk_execution.log"
        )

        scored = json.loads(
            (output / "risk_scored_detections.json").read_text(
                encoding="utf-8-sig"
            )
        )

        if len(scored) != len(detections):
            raise RuntimeError("Risk output count mismatch")

        update("Stage 5/5: Saving analysis summary")

        coverage = json.loads(
            (output / "coverage.json").read_text(
                encoding="utf-8-sig"
            )
        )

        summary = {
            "dataset": dataset,
            "classification": classification,
            "detection_events": len(detections),
            "scored_records": len(scored),
            "unique_matched_iocs": coverage.get(
                "unique_matched_iocs"
            ),
            "coverage_percent": coverage.get(
                "coverage_percent"
            ),
            "mitre_status": "Not evaluated for this run",
            "wazuh_status": (
                "Local matcher output generated; "
                "manager ingestion not verified"
            ),
            "limitations": [
                "Risk Engine v3 support for EXACT_URL and "
                "HTTP evidence requires further validation.",
                "IOC matches do not confirm compromise."
            ]
        }

        (output / "analysis_summary.json").write_text(
            json.dumps(summary, indent=2),
            encoding="utf-8"
        )

        save_status("completed")

        update("Analysis completed successfully")

        return summary

    except Exception as exc:

        save_status("failed", str(exc))

        raise


if __name__ == "__main__":

    if len(sys.argv) != 2:
        sys.exit(
            "Usage: python pipeline_controller.py RUN_DIRECTORY"
        )

    summary = run_analysis(sys.argv[1], print)

    print(json.dumps(summary, indent=2))
