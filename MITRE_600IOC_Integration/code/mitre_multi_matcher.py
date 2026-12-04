"""Evidence-constrained, offline MITRE ATT&CK candidate screening for Zeek/Wazuh JSONL.

All rules produce candidates only. No IOC match or port count confirms attacker intent.
Standard library only; no network calls, no changes to input, no automatic overwrite.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import ipaddress
import json
import math
from pathlib import Path
import statistics

RULES = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1595.001": ("Scanning IP Blocks", "Reconnaissance"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1071.001": ("Web Protocols", "Command and Control"),
    "T1071.004": ("DNS", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
}
NULLS = {"", "none", "null", "-", "(empty)", "(unset)"}

def clean(v):
    if v is None: return None
    s = str(v).strip()
    return None if s.lower() in NULLS else s

def number(v):
    try:
        a = float(v)
        return a if math.isfinite(a) else None
    except (ValueError, TypeError): return None

def epoch(v):
    v = clean(v)
    if not v: return None
    n = number(v)
    if n is not None:
        if n > 1e12: n /= 1000.0
        return n if n > 0 else None
    try: return datetime.fromisoformat(v.replace('Z', '+00:00')).timestamp()
    except ValueError: return None

def valid_ip(v):
    try: return str(ipaddress.ip_address(v)) if clean(v) else None
    except ValueError: return None

def internal(v, nets):
    ip = valid_ip(v)
    return bool(ip and any(ipaddress.ip_address(ip) in n for n in nets))

def bucket(ts, win):
    return math.floor(ts / win) * win if ts is not None else None

def ev_of(obj, index):
    if not isinstance(obj, dict): return None
    data = obj.get('data', obj)
    if not isinstance(data, dict): return None
    mid = clean(data.get('match_id')) or clean(obj.get('id')) or f'line-{index}'
    # Prefer event time over ingestion time.
    ts = epoch(data.get('ts')) or epoch(data.get('timestamp')) or epoch(obj.get('timestamp'))
    return dict(data=data, mid=mid, ts=ts,
        src=valid_ip(data.get('src_ip') or data.get('id.orig_h')),
        dst=valid_ip(data.get('dst_ip') or data.get('id.resp_h')),
        port=number(data.get('dst_port') or data.get('id.resp_p')),
        log=(clean(data.get('evidence_source')) or clean(data.get('evidence_log')) or '').lower(),
        threat=(clean(data.get('threat_type')) or '').lower(),
        state=(clean(data.get('conn_state')) or '').upper(),
        query=(clean(data.get('query')) or clean(data.get('dns_query')) or '').lower().rstrip('.'),
        host=(clean(data.get('host')) or clean(data.get('http_host')) or '').lower(),
        uri=clean(data.get('uri')) or clean(data.get('http_uri')),
        fuid=clean(data.get('fuid')) or (clean(data['resp_fuids'][0]) if isinstance(data.get('resp_fuids'), list) and data['resp_fuids'] else None),
        hash=clean(data.get('sha256')) or clean(data.get('md5')),
        method=(clean(data.get('method')) or '').upper(),
        status=int(number(data.get('status_code')) or 0),
        orig_bytes=number(data.get('orig_bytes')) or 0,
        resp_bytes=number(data.get('resp_bytes')) or number(data.get('response_body_len')) or 0,
    )

def recurrence(rows, min_events, max_cv):
    """Require timestamps and near-periodic observations; return intervals stats or None."""
    ts = sorted({r['ts'] for r in rows if r['ts'] is not None})
    if len(ts) < min_events: return None
    gaps = [b-a for a,b in zip(ts, ts[1:]) if b>a]
    if len(gaps) < min_events-1: return None
    avg = statistics.mean(gaps)
    if avg < 3 or avg > 3600: return None
    cv = statistics.pstdev(gaps) / avg
    if cv > max_cv: return None
    return {"mean_interval_seconds": round(avg,2), "interval_cv": round(cv,3), "observations_with_unique_timestamps":len(ts)}


RULES.update({
    "T1595.002": (
        "Vulnerability Scanning", "Reconnaissance"
    ),
    "T1595.003": (
        "Wordlist Scanning", "Reconnaissance"
    ),
    "T1190": (
        "Exploit Public-Facing Application", "Initial Access"
    ),
})


def analyze_http_behavior(events, a, groups):
    from urllib.parse import unquote
    from collections import defaultdict

    traffic = defaultdict(list)

    for ev in events:
        if "http.log" not in ev["log"]:
            continue

        if not ev["src"] or not ev["dst"] or not ev["uri"]:
            continue

        win = bucket(ev["ts"], a.window_seconds)

        if win is None:
            continue

        traffic[(ev["src"], ev["dst"], win)].append(ev)

    for (src, dst, win), rows in traffic.items():

        paths = set()
        suspicious = []
        exploit_attempts = []

        for ev in rows:
            uri = unquote(str(ev["uri"])).lower()
            path = uri.split("?", 1)[0]

            if path.startswith("/"):
                paths.add(path)

            if (
                "/.env" in path
                or "/.git/" in path
                or "/.aws/credentials" in path
                or "/etc/passwd" in path
                or "/actuator/env" in path
                or "wp-config.php" in path
                or "/credentials.json" in path
                or "/docker-compose.yml" in path
            ):
                suspicious.append(ev)

            if (
                "/@fs/etc/passwd" in uri
                or (
                    "../" in uri
                    and "/etc/passwd" in uri
                )
            ):
                exploit_attempts.append(ev)

        if len(suspicious) >= 3 and len({
            str(x["uri"]).split("?", 1)[0]
            for x in suspicious
        }) >= 3:
            add(
                groups,
                "T1595.002",
                "sensitive_path_probing",
                suspicious,
                {
                    "source_ip": src,
                    "destination_ip": dst,
                    "request_count": len(suspicious),
                    "sample_paths": sorted({
                        str(x["uri"]) for x in suspicious
                    })[:20]
                },
                "Multiple sensitive configuration or system paths probed. Vulnerability scanning candidate only.",
                win
            )

        failed_paths = {
            str(x["uri"]).split("?", 1)[0]
            for x in rows
            if x["status"] in (400, 403, 404)
            and str(x["uri"]).startswith("/")
        }

        if len(paths) >= 30 and len(failed_paths) >= 20:
            add(
                groups,
                "T1595.003",
                "http_path_enumeration",
                rows,
                {
                    "source_ip": src,
                    "destination_ip": dst,
                    "unique_paths": len(paths),
                    "failed_unique_paths": len(failed_paths),
                    "sample_paths": sorted(paths)[:20]
                },
                "High diversity of requested paths with repeated failures supports a wordlist scanning hypothesis.",
                win
            )

        if exploit_attempts:
            add(
                groups,
                "T1190",
                "potential_file_read_exploit_attempt",
                exploit_attempts,
                {
                    "source_ip": src,
                    "destination_ip": dst,
                    "attempts": len(exploit_attempts),
                    "sample_uris": sorted({
                        str(x["uri"])
                        for x in exploit_attempts
                    })[:20]
                },
                "Requests resemble public-facing application file-read exploit attempts. Exploit success is not established.",
                win
            )


def analyze(events, a):
    nets=[ipaddress.ip_network(x, strict=False) for x in a.internal_cidr]
    groups=[]
    scan=defaultdict(list); blocks=defaultdict(list); dns=defaultdict(list); http=defaultdict(list)
    excluded = Counter()
    for ev in events:
        window=bucket(ev['ts'], a.window_seconds)
        if window is None:
            excluded['missing_or_invalid_event_time']+=1
            continue
        if ev['src'] and ev['dst'] and ev['port'] is not None and 1 <= ev['port'] <= 65535 and 'conn.log' in ev['log']:
            if internal(ev['src'],nets) and internal(ev['dst'],nets):
                scan[('T1046',ev['src'],ev['dst'],window)].append(ev)
            elif not internal(ev['src'],nets):
                scan[('T1595',ev['src'],ev['dst'],window)].append(ev)
                if ipaddress.ip_address(ev['dst']).version == 4:
                    net=str(ipaddress.ip_network(ev['dst']+'/24',strict=False))
                    blocks[(ev['src'],net,window)].append(ev)
        if 'dns.log' in ev['log'] and ev['src'] and ev['query']:
            dns[(ev['src'],ev['query'],window)].append(ev)
        if 'http.log' in ev['log'] and ev['src'] and ev['host']:
            http[(ev['src'],ev['host'],window)].append(ev)
        # No T1105 without HTTP transfer metadata, file identity, and observable bytes.
        if 'http.log' in ev['log'] and ev['method']=='GET' and ev['status']==200 and ev['resp_bytes']>0 and (ev['fuid'] or ev['hash']) and ev['uri']:
            ext=ev['uri'].split('?',1)[0].lower()
            if any(ext.endswith(x) for x in ('.exe','.dll','.ps1','.sh','.bin','.elf')):
                add(groups,'T1105','http_file_transfer_candidate', [ev],
                    {'uri':ev['uri'], 'host':ev['host'], 'file_id':ev['fuid'], 'hash_observed':bool(ev['hash']), 'response_bytes':ev['resp_bytes']},
                    'An HTTP 200 response with bytes and file identity references a tool-like filename. Delivery or execution is not confirmed.', window)
    for (tech,src,dst,win),rows in sorted(scan.items()):
        ports={int(x['port']) for x in rows}
        if len(rows)<a.min_events or len(ports)<a.min_ports: continue
        add(groups,tech,'multi_port_pattern', rows,
            {'source_ip':src,'destination_ip':dst,'unique_destination_ports':len(ports),'connection_states':dict(Counter(r['state'] or 'unknown' for r in rows))},
            f'{len(ports)} unique destination ports across {len(rows)} connection observations in {a.window_seconds}s. Investigate authorization, direction and service patterns.',win)
    for (src,network,win),rows in sorted(blocks.items()):
        targets={r['dst'] for r in rows}
        if len(rows)<a.min_events or len(targets)<a.min_targets: continue
        add(groups,'T1595.001','multiple_hosts_in_ipv4_block',rows,
            {'source_ip':src, 'target_network':network,'unique_destination_ips':len(targets)},
            f'{len(targets)} different IPv4 hosts in the same /24 within {a.window_seconds}s. Could be authorized discovery; no hostile intent inferred.',win)
    # Protocol C2 candidates require independent C2-related context AND periodic observations.
    for (src,query,win),rows in sorted(dns.items()):
        c2=[r for r in rows if bool(set(r['threat'].split(',')) & {'botnet_cc','command_and_control','c2'})]
        if len(c2)<a.min_beacons: continue
        stats=recurrence(rows,a.min_beacons,a.max_interval_cv)
        if stats:
            add(groups,'T1071.004','dns_recurrence_with_c2_context',rows,
                {'source_ip':src,'dns_query':query,**stats},
                'Periodic DNS requests with independent C2-labelled intelligence; neither DNS activity nor threat label proves C2.',win)
    for (src,host,win),rows in sorted(http.items()):
        c2=[r for r in rows if bool(set(r['threat'].split(',')) & {'botnet_cc','command_and_control','c2'})]
        if len(c2)<a.min_beacons: continue
        stats=recurrence(rows,a.min_beacons,a.max_interval_cv)
        if stats:
            add(groups,'T1071.001','http_recurrence_with_c2_context',rows,
                {'source_ip':src,'http_host':host,**stats},
                'Periodic HTTP requests with independent C2-labelled intelligence. HTTP usage alone is not C2.',win)
    analyze_http_behavior(events, a, groups)
    groups.sort(key=lambda g:(g['technique_id'],g['window_start_unix'] or 0, g['group_id']))
    ids=sorted({t for g in groups for t in g['match_ids']})
    techs=sorted({g['technique_id'] for g in groups})
    counts=Counter(g['technique_id'] for g in groups)
    assoc={tech:len({m for g in groups if g['technique_id']==tech for m in g['match_ids']}) for tech in techs}
    return {'schema_version':'2.0','dataset':a.dataset,'evidence_source':str(a.alerts),
        'total_input_alerts':len(events),'confirmed_techniques':0,
        'candidate_techniques':techs,'candidate_technique_count':len(techs),
        'candidate_groups_total':len(groups),'unique_alerts_associated':len(ids),
        'candidate_group_counts_by_technique':dict(counts),
        'unique_alerts_by_technique':assoc,
        'mapping_policy':'Behavior candidates only. No confirmed techniques. IOC matches do not demonstrate adversary objectives.',
        'limitations':['Only Wazuh/Zeek events present in input can be assessed. Missing HTTP/DNS/files evidence cannot support those techniques.',
                       'Window and event-count thresholds are analyst-configurable heuristics, not MITRE official criteria.',
                       'Wazuh ingestion timestamps are used only when event timestamps are unavailable; this may distort timing.',
                       'One event may support multiple different candidate hypotheses; per-technique counts must not be added as unique alert totals.',
                       'T1595 versus T1046 uses operator-provided internal CIDRs and is not an attribution of attacker intent.'],
        'config':{'window_seconds':a.window_seconds,'min_ports':a.min_ports,'min_events':a.min_events,'min_targets':a.min_targets,'min_beacons':a.min_beacons,'max_interval_cv':a.max_interval_cv,'internal_cidrs':a.internal_cidr},
        'excluded':dict(excluded),'groups':groups}

def add(groups,tech,kind,rows,evidence,reason,window):
    mids=list(dict.fromkeys(r['mid'] for r in rows))
    if not mids:return
    import hashlib
    key=f'{tech}:{kind}:{window}:'+','.join(sorted(mids))
    gid=hashlib.sha256(key.encode()).hexdigest()[:16]
    name,tactic=RULES[tech]
    groups.append({'group_id':gid,'technique_id':tech,'technique_name':name,'tactic':tactic,
       'mapping_status':'candidate_only','confirmed_techniques':[],
       'evidence_pattern':kind,'evidence':evidence,'mapping_reason':reason,
       'event_count':len(rows),'unique_match_ids':len(mids),'match_ids':mids,
       'window_start_unix':window,'window_end_unix':window+args_window_holder[0]})
# Set per run, internal only; add() is called from analyze without changing external API.
args_window_holder=[600]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--alerts',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--dataset',default='NEW_EVENT_SCREENING')
    p.add_argument('--internal-cidr',action='append',default=[],help='Trusted internal subnet, repeatable; e.g. 10.0.0.0/8')
    p.add_argument('--window-seconds',type=int,default=600)
    p.add_argument('--min-ports',type=int,default=20)
    p.add_argument('--min-events',type=int,default=20)
    p.add_argument('--min-targets',type=int,default=10)
    p.add_argument('--min-beacons',type=int,default=6)
    p.add_argument('--max-interval-cv',type=float,default=0.3)
    a=p.parse_args()
    if a.out.exists():p.error('Output already exists. Choose a new output path; evidence files are never overwritten.')
    if a.window_seconds < 60 or a.min_ports<2 or a.min_events<2 or a.min_targets<2 or a.min_beacons<3 or not 0<=a.max_interval_cv<=1:p.error('Invalid screening thresholds')
    try: [ipaddress.ip_network(x,strict=False) for x in a.internal_cidr]
    except ValueError as e:p.error(str(e))
    args_window_holder[0]=a.window_seconds
    events=[];bad=0
    with a.alerts.open(encoding='utf-8-sig') as stream:
        for i,line in enumerate(stream,1):
            if not line.strip():continue
            try:o=json.loads(line)
            except json.JSONDecodeError:bad+=1;continue
            e=ev_of(o,i)
            if e: events.append(e)
            else:bad+=1
    res=analyze(events,a)
    res['invalid_or_nonobject_lines']=bad
    a.out.parent.mkdir(parents=True,exist_ok=True)
    # exclusive creation to avoid overwriting even if output appeared between check and write
    with a.out.open('x',encoding='utf-8') as f:json.dump(res,f,ensure_ascii=False,indent=2);f.write('\n')
    print(f'Input alerts: {len(events)}; excluded invalid: {bad}')
    print(f'Candidate techniques: {res["candidate_techniques"]} ({res["candidate_technique_count"]} distinct)')
    print(f'Candidate groups: {res["candidate_groups_total"]}; unique linked events: {res["unique_alerts_associated"]}')
    print(f'Group counts: {res["candidate_group_counts_by_technique"]}')
    print('Confirmed techniques: 0 (policy)')
    print(f'Output: {a.out}')
if __name__=='__main__':main()
