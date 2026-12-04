
import sqlite3
import ipaddress
import hashlib
from pathlib import Path
from datetime import datetime, timezone

DB = Path("data/threat_intel_expanded.db")
FEED = Path("data/feeds/blocklist_ips.txt")
SOURCE = "Blocklist.de"

if not DB.exists() or not FEED.exists():
    raise FileNotFoundError("Database or feed missing")

now = datetime.now(timezone.utc).isoformat()

ips = set()
invalid = 0

for line in FEED.read_text(encoding="utf-8-sig").splitlines():
    line = line.strip()

    if not line or line.startswith("#"):
        continue

    try:
        ip = ipaddress.ip_address(line)

        if ip.is_global:
            ips.add(str(ip))
        else:
            invalid += 1

    except ValueError:
        invalid += 1

con = sqlite3.connect(DB)

try:
    before = con.execute(
        "SELECT COUNT(*) FROM iocs"
    ).fetchone()[0]

    before_ip = con.execute(
        "SELECT COUNT(*) FROM iocs "
        "WHERE ioc_type IN ('ip', 'ipv4', 'ipv6')"
    ).fetchone()[0]

    existing = {
        row[0] for row in con.execute(
            "SELECT ioc FROM iocs "
            "WHERE LOWER(source) = LOWER(?)",
            (SOURCE,)
        )
    }

    added = 0
    skipped = 0

    for ip in sorted(ips):

        if ip in existing:
            skipped += 1
            continue

        ioc_id = hashlib.sha256(
            f"{SOURCE}|ip|{ip}".encode()
        ).hexdigest()

        con.execute("""
            INSERT INTO iocs (
                id, ioc, ioc_type, source,
                threat_type, malware, confidence,
                first_seen, last_seen, reporter,
                tags, original_ioc_ref
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ioc_id,
            ip,
            "ip",
            SOURCE,
            "reported_abusive_activity",
            None,
            None,
            None,
            None,
            SOURCE,
            '["blocklist","reported-abuse"]',
            None
        ))

        added += 1

    after = con.execute(
        "SELECT COUNT(*) FROM iocs"
    ).fetchone()[0]

    after_ip = con.execute(
        "SELECT COUNT(*) FROM iocs "
        "WHERE ioc_type IN ('ip', 'ipv4', 'ipv6')"
    ).fetchone()[0]

    integrity = con.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    if integrity != "ok":
        raise RuntimeError(integrity)

    con.commit()

    print("\n===== IP IMPORT REPORT =====")
    print("Source:", SOURCE)
    print("Import timestamp:", now)
    print("Valid unique feed IPs:", len(ips))
    print("Invalid/non-public IPs:", invalid)
    print("Already imported:", skipped)
    print("New IP records added:", added)
    print("Total IOCs before:", before)
    print("Total IOCs after:", after)
    print("IP records before:", before_ip)
    print("IP records after:", after_ip)
    print("Database integrity:", integrity)

except Exception:
    con.rollback()
    raise

finally:
    con.close()
