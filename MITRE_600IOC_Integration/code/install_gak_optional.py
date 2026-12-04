"""Optional, reversible addition to GAK Workspace MITRE page (does not overwrite older mappings).

Run with --gak PATH after making/reviewing a dynamic scan JSON in
<project>/results/mitre_dynamic/latest.json. Writes backups; validates markers first.
"""
import argparse
from pathlib import Path
import shutil

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--gak',type=Path,required=True,help='K:/Wazuh-Project/FINAL/gak')
a=p.parse_args()
backend=a.gak/'backend_api'/'workspace.py'
frontend=a.gak/'src'/'Workspace.jsx'
if not backend.is_file() or not frontend.is_file():p.error('workspace.py or Workspace.jsx missing; no files changed')
b=backend.read_text(encoding='utf-8-sig');f=frontend.read_text(encoding='utf-8-sig')
old='return {"status": status, "mapping": mapping if isinstance(mapping, dict) else None, "week4": w4}'
new='''dynamic, dyn_status = read_json("results/mitre_dynamic/latest.json")
      return {"status": status, "mapping": mapping if isinstance(mapping, dict) else None, "week4": w4,
              "dynamic": dynamic if dyn_status == "ok" and isinstance(dynamic, dict) else None}'''
# indent: original '      return' starts after six spaces, replace substring without indentation of first line,
# resulting first line inherits original indentation.
if '"dynamic": dynamic if dyn_status' not in b:
 if old not in b:p.error('MITRE endpoint return marker missing; no files changed')
 b2=b.replace(old,new,1)
else:b2=b
marker='    {sm.conclusion&&<Notice kind="info">'
fragment='''    {d.dynamic&&<><Notice kind="info"><b>Dynamic MITRE behavior screening:</b> {d.dynamic.candidate_technique_count} candidate technique IDs, {d.dynamic.candidate_groups_total} groups, {d.dynamic.unique_alerts_associated} distinct linked events, and 0 confirmed techniques. This is a separate dataset and is not merged into the static Week 3/4 metrics.</Notice>
      <Card t="Dynamic multi-technique candidates" s="Evidence-driven screening; first 25 groups, candidate only">{Array.isArray(d.dynamic.groups)&&d.dynamic.groups.length>0?<AutoTable rows={d.dynamic.groups.slice(0,25).map(g=>({technique_id:g.technique_id,technique_name:g.technique_name,mapping_status:g.mapping_status,event_count:g.event_count,window_start_unix:g.window_start_unix,evidence_pattern:g.evidence_pattern}))}/>:<Empty t="No supported candidate behaviors in this dataset"/>}</Card></>}
'''
if 'Dynamic MITRE behavior screening:' not in f:
 if marker not in f:p.error('Frontend MITRE marker missing; no files changed')
 f2=f.replace(marker,fragment+marker,1)
else:f2=f
if b==b2 and f==f2:
 print('Already installed. No files changed.');raise SystemExit(0)
for file,text in [(backend,b2),(frontend,f2)]:
 if file.read_text(encoding='utf-8-sig')!=text:
  backup=file.with_suffix(file.suffix+'.before_multitechnique.bak')
  if not backup.exists():shutil.copy2(file,backup)
  file.write_text(text,encoding='utf-8')
  print(f'Patched: {file} (backup: {backup})')
print('Next: restart Uvicorn; npm run build; verify /api/ws/mitre returns dynamic property.')
