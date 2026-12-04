#!/usr/bin/env python3
"""Rebuild src/data.json from the threat-intel project outputs.

Usage (from the gak folder):
    python scripts/build_data.py --project ../threat-intel-project
    python scripts/build_data.py --project ../threat-intel-project --run results/unified/final-db-test
"""
import argparse, collections, json, re, sys, os
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--project", default=os.getenv("THREAT_INTEL_PROJECT", ".."), help="path to the threat-intel-project folder (or set THREAT_INTEL_PROJECT)")
ap.add_argument("--run", default="results/unified/final-db-test",
                help="folder (inside the project) holding risk_scored_detections.json and coverage.json")
ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "src" / "data.json"))
a = ap.parse_args()
P = Path(a.project).resolve()

def need(rel):
    f = P / rel
    if not f.exists():
        sys.exit(f"Missing file: {f}\nCheck --project (and --run) paths.")
    return f

print("Reading detections...")
det = json.load(open(need(f"{a.run}/risk_scored_detections.json"), encoding="utf-8"))
cov = json.load(open(need(f"{a.run}/coverage.json"), encoding="utf-8"))
inv = json.load(open(need("investigation/investigation_records.json"), encoding="utf-8"))
mit = json.load(open(need("mitre/week4_mapping.json"), encoding="utf-8"))
val = json.load(open(need("results/person3-week4/handover/evidence/person3_wazuh_live_validation.json"), encoding="utf-8"))
rules_xml = open(need("wazuh/rules/local_rules.xml"), encoding="utf-8").read()

t0 = min(x["timestamp"] for x in det)
ips, ix, states, sx = [], {}, [], {}
def I(v):
    if v not in ix: ix[v] = len(ips); ips.append(v)
    return ix[v]
def S(v):
    if v not in sx: sx[v] = len(states); states.append(v)
    return sx[v]

ev, iocs = [], {}
for x in det:
    ev.append([int(x["timestamp"] - t0), I(x["src_ip"]), I(x["dst_ip"]), x["src_port"], x["dst_port"],
               S(x["conn_state"]), 0 if x["matched_field"] == "id.orig_h" else 1, x["risk_score"],
               I(x["ioc"]), x.get("orig_bytes") or 0, x.get("resp_bytes") or 0])
    o = iocs.setdefault(x["ioc"], dict(ioc=x["ioc"], src=x["ioc_source"], tt=x["threat_type"], n=0, mx=0, reasons=set()))
    o["n"] += 1
    o["mx"] = max(o["mx"], x["risk_score"])
    o["reasons"].update(x["risk_score_details"]["reasons"])
for o in iocs.values(): o["reasons"] = sorted(o["reasons"])

cases = []
for i in inv:
    d, ra = i["detection"], i["risk_assessment"]
    cases.append(dict(id=i["investigation_id"], status=i["status"], ind=d["indicator"], it=d["indicator_type"],
        tt=d["threat_type"], conf=d.get("confidence"), mt=d["match_type"], src=d["source"], sip=d.get("src_ip"),
        dip=d.get("dst_ip"), port=d.get("port"), uid=d.get("zeek_uid"), wr=i["wazuh"]["expected_rule_id"],
        wl=i["wazuh"]["expected_rule_level"], wd=i["wazuh"]["expected_rule_description"],
        wv=i["wazuh"]["alert_verified_for_this_event"], ev=i["supporting_evidence"], rs=ra["risk_score"],
        rl=ra["risk_level"], rr=ra["risk_score_details"]["reasons"], mitre=i["mitre"]["mapping_status"],
        mr=i["mitre"]["reason"], concl=i.get("analyst_conclusion")))

print("Reading Wazuh alerts...")
rd, lv = collections.Counter(), collections.Counter()
alerts = need("wazuh/evidence/week4_final_alerts.jsonl")
with open(alerts, encoding="utf-8") as f:
    for line in f:
        if line.strip():
            j = json.loads(line); rd[j["rule"]["id"]] += 1; lv[j["rule"]["level"]] += 1

rules = []
for m in re.finditer(r'<rule id="(\d+)" level="(\d+)">(.*?)</rule>', rules_xml, re.S):
    d = re.search(r"<description>(.*?)</description>", m.group(3))
    rules.append([m.group(1), int(m.group(2)), d.group(1) if d else ""])

data = dict(
    t0=t0, cov=cov, ips=ips, states=states, ev=ev,
    iocs=sorted(iocs.values(), key=lambda o: -o["mx"] * 1e6 - o["n"]), inv=cases,
    mitre=dict(total=mit["total_wazuh_alerts"], groups_n=mit["scanning_candidate_groups"],
               t1595=mit["alerts_associated_with_T1595"], policy=mit["mapping_policy"],
               groups=[[g["source_ip"], g["destination_ip"], g["alert_count"], g["unique_destination_ports"]] for g in mit["groups"]]),
    wazuh=dict(alerts=sum(rd.values()), dist=dict(rd), levels=dict(lv), rules=rules,
               val=[[r["match_id"], r["indicator"], r["risk_score"], r["risk_level"], r["archive_count"],
                     r["alert_count"], r["rule_ids"][0], r["mitre_status"]] for r in val["records"]],
               valdist=val["rule_distribution"]))
Path(a.out).parent.mkdir(parents=True, exist_ok=True)
json.dump(data, open(a.out, "w"), separators=(",", ":"))
print(f"Done: {len(ev):,} events, {len(iocs)} IOCs, {len(cases)} cases -> {a.out}")
