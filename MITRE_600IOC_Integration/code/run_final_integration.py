"""Join original IOC detection records to behavior-based MITRE screening of the SAME Wazuh evidence.

No mutations to source data. Matching is candidate-only; risk scores are not MITRE confidence.
Requires Python 3.9+. Standard library only.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MATCHER = HERE / 'mitre_multi_matcher.py'


def load_detections(path):
    obj = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(obj, list): raise ValueError('Detection input must be a JSON array')
    for n, row in enumerate(obj,1):
        if not isinstance(row,dict) or not row.get('match_id'):
            raise ValueError(f'Detection {n} is not an object with match_id')
    return obj


def load_alerts(path):
    rows = []
    with path.open(encoding='utf-8-sig') as f:
        for n,line in enumerate(f,1):
            if not line.strip():continue
            value = json.loads(line)
            d = value.get('data', value) if isinstance(value,dict) else None
            if not isinstance(d,dict) or not d.get('match_id'):
                raise ValueError(f'Alert {n} lacks data.match_id')
            rows.append(value)
    return rows


def cross_reference(detections, alerts, screened):
    by_id = {}
    for row in detections:
        mid = str(row['match_id'])
        if mid in by_id: raise ValueError('Duplicate detection match_id: ' + mid)
        by_id[mid] = row
    alert_ids=[]
    for row in alerts:
        d = row.get('data',row)
        alert_ids.append(str(d['match_id']))
    if len(alert_ids) != len(set(alert_ids)):
        raise ValueError('Duplicate alert match IDs; investigate duplicate ingestion')
    linked=defaultdict(set)
    for g in screened['groups']:
        if g.get('mapping_status') != 'candidate_only':
            raise ValueError('Expected candidate-only groups')
        for mid in g['match_ids']:
            linked[str(mid)].add(g['technique_id'])
    unknown_linked = set(linked) - set(alert_ids)
    if unknown_linked: raise ValueError(f'Mapping references {len(unknown_linked)} missing alert IDs')
    linked_rows=[]
    for mid in alert_ids:
        r=by_id.get(mid)
        if not r: continue
        techniques=sorted(linked.get(mid,()))
        linked_rows.append({
            'match_id':mid,'ioc_id':r.get('ioc_id'), 'ioc_value':r.get('ioc') or r.get('ioc_value'),
            'ioc_source':r.get('ioc_source') or r.get('source'),
            'match_type':r.get('match_type'), 'evidence_source':r.get('evidence_source'),
            'src_ip':r.get('src_ip'),'dst_ip':r.get('dst_ip'),
            'risk_score':r.get('risk_score'),'risk_level':r.get('risk_level'),
            'candidate_techniques':techniques, 'confirmed_techniques':[],
            'mapping_status':'candidate_only' if techniques else 'not_mapped',
        })
    unique_ioc_records = {str(r.get('ioc_id')) for r in detections if r.get('ioc_id') is not None}
    unique_values={str(r.get('ioc') or r.get('ioc_value')) for r in detections if r.get('ioc') or r.get('ioc_value')}
    summary={
        'dataset':screened.get('dataset'),
        'detection_events':len(detections),
        'distinct_original_ioc_records_in_detections':len(unique_ioc_records),
        'distinct_ioc_values_in_detections':len(unique_values),
        'wazuh_alerts':len(alert_ids),'alerts_matched_to_detection_ids':len(linked_rows),
        'detections_without_wazuh_alert':len(set(by_id)-set(alert_ids)),
        'wazuh_alerts_without_detection':len(set(alert_ids)-set(by_id)),
        'distinct_candidate_technique_ids':len(screened.get('candidate_techniques',[])),
        'candidate_techniques':screened.get('candidate_techniques',[]),
        'candidate_groups':screened.get('candidate_groups_total',0),
        'distinct_candidate_associated_alerts':screened.get('unique_alerts_associated',0),
        'confirmed_techniques':0,
        'notes':[
            'IOC records, IOC values, detections, alerts, and mapped events have different denominators.',
            'Wazuh coverage is NOT complete if detections_without_wazuh_alert is positive.',
            'Candidate technique mapping does not independently confirm malicious activity.',
            'Scoring status is preserved but never converted to technique confirmation.',
        ],
    }
    return summary,linked_rows


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project',required=True,type=Path)
    p.add_argument('--detections',default='results/unified/final-db-test/risk_scored_detections.json')
    p.add_argument('--alerts',default='wazuh/evidence/week4_final_alerts.jsonl')
    p.add_argument('--out-dir',required=True,type=Path)
    p.add_argument('--window-seconds',type=int,default=600)
    p.add_argument('--internal-cidr',action='append',default=[])
    p.add_argument('--dataset',default='REAL_PCAP_2026_11_25_FINAL')
    args=p.parse_args()
    root=args.project.resolve()
    def resolve(v):
        x=Path(v);return x.resolve() if x.is_absolute() else (root/x).resolve()
    ds, wa=resolve(args.detections),resolve(args.alerts)
    out=args.out_dir.resolve()
    if not ds.is_file() or not wa.is_file():p.error(f'Missing input: {ds} or {wa}')
    if out.exists() and any(out.iterdir()):p.error('Output directory must be new or empty; existing results are never replaced')
    out.mkdir(parents=True,exist_ok=True)
    dynamic=out/'dynamic_mitre.json'
    command=[sys.executable,str(MATCHER),'--alerts',str(wa),'--out',str(dynamic),'--dataset',args.dataset,'--window-seconds',str(args.window_seconds)]
    for net in args.internal_cidr:command.extend(['--internal-cidr',net])
    print('Running behavioral MITRE screening on existing Wazuh evidence...',flush=True)
    subprocess.run(command,check=True)
    screen=json.loads(dynamic.read_text(encoding='utf-8'))
    detections=load_detections(ds);alerts=load_alerts(wa)
    summary, links=cross_reference(detections,alerts,screen)
    (out/'integration_summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    with (out/'mitre_event_links.jsonl').open('x',encoding='utf-8') as f:
        for row in links:f.write(json.dumps(row,ensure_ascii=False)+'\n')
    print('INTEGRATION COMPLETE - NO SOURCE FILES MODIFIED')
    for k,v in summary.items():
        if k!='notes': print(f'{k}: {v}')
    print('Output files:',out)

if __name__=='__main__':main()
