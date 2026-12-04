import {Fragment,useMemo,useRef,useState} from 'react'
import {fmt} from './lib.js'
import {Bars} from './ui.jsx'
import {useWS,useApi,Gate,Notice,Badge,RiskBadge,StatusBadge,Kpis,Card,Empty,Expander,Code,KVCard,RiskPanel,Donut,VBars,ChipFilter,PagedTable,AutoTable,
  RISK_ORDER,RISK_COLORS,SERIES,TEAL,CYAN,VIOLET,AMBER,STATUS_STYLE,label,miss,arr,isObj,fv} from './wsui.jsx'

const useDataset=()=>{const {ds}=useWS();return useApi('/api/ws/dataset/'+ds)}
const hasRisk=r=>r.some(x=>x.risk_score!=null)
const count=(rows,f)=>{const m={};rows.forEach(r=>{const k=f(r);m[k]=(m[k]||0)+1});return Object.entries(m).sort((a,b)=>b[1]-a[1])}
const lvCount=(rows,l)=>rows.filter(r=>r.risk_level===l).length
const riskRows=rows=>{const c=Object.fromEntries(count(rows,r=>r.risk_level));return RISK_ORDER.map(l=>[l,c[l]||0])}
const download=(name,rows)=>{const keys=Object.keys(rows[0]||{}),q=v=>`"${String(v??'').replace(/"/g,'""')}"`
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+[keys.join(','),...rows.map(r=>keys.map(k=>q(r[k])).join(','))].join('\n')],{type:'text/csv'}));a.download=name;a.click()}
const matches=(r,t,skip)=>Object.entries(r).some(([k,v])=>k!==skip&&v!=null&&typeof v!=='object'&&String(v).toLowerCase().includes(t))

// ------------------------------------------------------------ dataset bar ---
export function DatasetBar(){
  const {ds,setDs,reload}=useWS(),s=useApi('/api/ws/datasets'),list=s.data||[],cur=list.find(x=>x.key===ds)
  return <div className="dsbar"><label htmlFor="dsel">Detection dataset</label>
    <select id="dsel" value={ds} onChange={e=>setDs(e.target.value)}>{list.length?list.map(x=><option key={x.key} value={x.key}>{x.name}</option>):<option value={ds}>{ds}</option>}</select>
    {cur&&(cur.synthetic?<><Badge c={AMBER}>Synthetic data</Badge><Badge c="#FF5364">Not real incidents</Badge></>:<><Badge c={TEAL}>Project data</Badge><Badge c={CYAN}>Not synthetic</Badge></>)}
    <span className="dn">{cur?cur.note:s.err&&'GAK API unavailable — dataset list not loaded.'}</span>
    <button className="btn ghost" onClick={reload} title="Re-read local evidence files">⟳ Reload</button></div>}

export function DsNotices({d,page}){
  const c=d.cfg
  return <>{c.synthetic&&<Notice kind="warn"><b>Synthetic validation dataset.</b> These events exist to test matching and scoring. They are not real-world incidents.</Notice>}
    {d.status==='missing'&&<Notice kind="danger"><b>Dataset file not found:</b> <code>{c.path}</code></Notice>}
    {['invalid','unreadable'].includes(d.status)&&<Notice kind="danger"><b>Dataset file could not be read</b> ({d.status}): <code>{c.path}</code></Notice>}
    {c.key==='production'&&d.status==='ok'&&!d.records.length&&<Notice kind="info">No real detections are present in the official output. This is consistent with the project README: the captured traffic and the IOC feed cover different time periods.</Notice>}</>}

// --------------------------------------------------- overview (home add-on) ---
export function DatasetOverview(){
  const s=useDataset(),ioc=useApi('/api/ws/ioc-summary'),mp=useApi('/api/ws/mitre')
  return <section style={{marginTop:40}}><h2 className="sec">Selected dataset</h2><p className="pp">Unified view of the detection dataset chosen in the bar above, the IOC database and the MITRE evidence review.</p>
  <Gate s={s}>{d=>{
    const r=d.records,o=ioc.data,sm=mp.data?.mapping?.summary,conf=sm?.confirmed_techniques??(mp.data?.mapping?arr(mp.data.mapping.confirmed_mappings).length:null)
    const states=count(r.filter(x=>x.conn_state),x=>x.conn_state),uniq=new Set(r.map(x=>x.indicator)).size,scored=hasRisk(r)
    const rc=riskRows(r).filter(x=>x[1]>0),types=count(r,x=>x.indicator_type||'unknown')
    const recent=[...r].sort((a,b)=>String(b.timestamp).localeCompare(String(a.timestamp))).slice(0,8)
    return <><DsNotices d={d}/>
    <Notice kind="info"><b>{fmt(r.length)}</b> detection{r.length!==1?'s':''} in <b>{d.cfg.short}</b>{states.length>0&&<> · connection states: {states.map(([k,v])=><span key={k}><b>{k}</b> ×{v} </span>)}</>}{r.length>0&&<> · <b>{uniq}</b> unique indicator{uniq!==1?'s':''}</>} · Risk scores prioritize investigation; they do not prove compromise.</Notice>
    <Kpis items={[['IOC records',o?.total!=null?fmt(o.total):'—',o?.total!=null?'local SQLite database':'database unavailable',TEAL],['Detections',fmt(r.length),d.cfg.short,CYAN],
      ['Critical risk',fmt(lvCount(r,'Critical')),scored?'scored detections':'not scored',RISK_COLORS.Critical],['High risk',fmt(lvCount(r,'High')),scored?'scored detections':'not scored',RISK_COLORS.High],
      ['MITRE confirmed',conf!=null?fmt(conf):'—','per mitre/mapping.json',VIOLET]]}/>
    <div className="cols2">
      <Card t="Detection activity by indicator type" s="IOC matches per indicator type in the selected dataset.">{types.length?<VBars rows={types} colors={types.map((_,i)=>SERIES[i%SERIES.length])}/>:<Empty t="No detection activity to chart" d="The selected dataset has no records with an indicator type."/>}</Card>
      <Card t="Risk distribution" s="Investigation-priority levels.">{scored?<Donut rows={rc} colors={rc.map(x=>RISK_COLORS[x[0]])} center={r.length}/>:<Empty t="No scored detections" d="This dataset does not include risk scores."/>}</Card>
      <Card t="Recent detection activity" s="Latest records, newest first. Only columns present in the dataset are shown.">{recent.length?<PagedTable rows={recent} size={8} cols={[['timestamp','Timestamp'],['indicator','Indicator',null,1],['indicator_type','Type'],['risk_score','Score'],['risk_level','Level',x=><RiskBadge l={x.risk_level}/>],['source','Source']].filter(c=>recent.some(x=>!miss(x[c[0]])))}/>:<Empty t="No detections available" d="No records were found for the selected dataset."/>}</Card>
      <Card t="Intelligence sources" s="IOC records contributed by each feed.">{o?.sources?.length?<Bars rows={o.sources.map(x=>[x.source,x.count])}/>:<Empty t="IOC source breakdown unavailable" d={o?.error||ioc.err||'The IOC table is empty.'}/>}</Card></div></>}}</Gate></section>}

// -------------------------------------------------------- detection alerts ---
function Investigation({r}){
  return <section style={{marginTop:22}}><h2 className="sec" style={{marginTop:0}}>Detection investigation</h2>
    <div className="row"><span className="big">{r.indicator||'Detection'}</span><RiskBadge l={r.risk_level}/>{!miss(r.match_type)&&<Badge c={CYAN}>{r.match_type}</Badge>}{!miss(r.evidence_source)&&<Badge c={VIOLET}>{r.evidence_source}</Badge>}</div>
    <div className="cols2"><div className="stack"><KVCard title="1 · IOC information" rec={r} keys={['match_id','timestamp','indicator','ioc_value','indicator_type','ioc_type']}/><KVCard title="2 · Threat intelligence" rec={r} keys={['source','threat_type','malware','confidence','ioc_first_seen']}/></div>
    <div className="stack"><KVCard title="3 · Network evidence" rec={r} keys={['evidence_source','src_ip','dst_ip','port','protocol','domain','uid','conn_state','orig_bytes','resp_bytes']}/><KVCard title="5 · Match information" rec={r} keys={['match_type','matched_field']}/></div></div>
    <RiskPanel rec={r}/></section>}

function DetInner(){
  const s=useDataset(),[f,setF]=useState({indicator_type:null,risk_level:null,source:null}),[q,setQ]=useState(''),[pick,setPick]=useState(null),ref=useRef()
  return <Gate s={s}>{d=>{
    const r=d.records;if(!r.length)return <><DsNotices d={d}/><Empty t="No detections in the selected dataset" d="Choose another dataset in the bar above, or verify the evidence file."/></>
    const opt=k=>{const v=[...new Set(r.map(x=>x[k]).filter(x=>!miss(x)).map(String))];return k==='risk_level'?[...RISK_ORDER.filter(x=>v.includes(x)),...v.filter(x=>!RISK_ORDER.includes(x)).sort()]:v.sort()}
    const ok=(k,x)=>!f[k]||f[k].has(String(x[k])),t=q.trim().toLowerCase()
    const rows=r.filter(x=>ok('indicator_type',x)&&ok('risk_level',x)&&ok('source',x)&&(!t||matches(x,t,'risk_score_details')))
    const hc=lvCount(rows,'High')+lvCount(rows,'Critical'),sel=pick!=null?rows[pick]:null
    const cols=['timestamp','indicator','indicator_type','risk_score','risk_level','threat_type','match_type','src_ip','dst_ip','port','evidence_source','source','uid'].filter(k=>r.some(x=>!miss(x[k])))
    return <><DsNotices d={d}/>
    <Card t="Filters" s="All filters combine. Search covers every text field except the score explanation.">
      <div className="filters">{['indicator_type','risk_level','source'].filter(k=>opt(k).length).map(k=><ChipFilter key={k} label={label(k)} options={opt(k)} value={f[k]} onChange={v=>{setF({...f,[k]:v});setPick(null)}}/>)}
      <input placeholder="Search indicator, IP, domain, UID or match ID" value={q} onChange={e=>{setQ(e.target.value);setPick(null)}} aria-label="Search detections"/></div></Card>
    <Kpis items={[['Matching detections',fmt(rows.length),`of ${fmt(r.length)} in dataset`,TEAL],['Unique indicators',fmt(new Set(rows.map(x=>x.indicator)).size),'distinct IOC values',CYAN],['Threat sources',fmt(new Set(rows.map(x=>x.source).filter(Boolean)).size),'contributing feeds',VIOLET],['High / Critical',hasRisk(r)?fmt(hc):'—',hasRisk(r)?'scored detections':'not scored',RISK_COLORS.High]]}/>
    <Card t="Detections" s={`${fmt(rows.length)} matching record(s). Select a row to open the investigation panel.`}>
      {rows.length?<><PagedTable rows={rows} picked={pick} size={15} onPick={i=>{setPick(i);setTimeout(()=>ref.current?.scrollIntoView?.({behavior:'smooth'}),50)}}
        cols={cols.map(k=>[k,label(k),k==='risk_level'?x=><RiskBadge l={x.risk_level}/>:null,['indicator','src_ip','dst_ip','port','uid'].includes(k)])}/>
        <div style={{marginTop:12}}><button className="btn ghost" onClick={()=>download('gak-detections.csv',rows.map(({risk_score_details,...x})=>x))}>⇩ Export filtered (CSV)</button></div></>
      :<Empty t="No records match the current filters" d="Relax a filter or clear the search term."/>}</Card>
    <div ref={ref}>{sel&&<Investigation r={sel}/>}</div></>}}</Gate>}
export function DetectionAlerts(){const {ds}=useWS();return <DetInner key={ds}/>}

// ----------------------------------------------------------- risk analysis ---
const METH=[['Confidence','90–100',30],['Confidence','75–89',24],['Confidence','50–74',16],['Confidence','1–49',8],['Threat classification','payload_delivery',12],['Threat classification','botnet_cc',10],['Threat classification','malware',10],['Threat classification','credential_theft',10],['Threat classification','phishing',8],['Match type','EXACT_IP_PORT',20],['Match type','URL_IP_PORT_MATCH',18],['Match type','EXACT_DOMAIN',15],['Match type','EXACT_IP',14],['Match type','SUBDOMAIN',12],['Network evidence','DNS observation',5],['Network evidence','Connection with observed bytes',15],['Network evidence','S0 or no response',0]]
function Methodology(){let last=null
  return <Card t="Scoring methodology" s="Confidence, threat classification, match type and observed network evidence contribute to a normalized score. Maximum raw score: 77.">
    <div className="meth">{METH.map(([f,c,p],i)=>{const h=f!==last;last=f;return <Fragment key={i}><div className="f">{h?f:''}</div><div>{c} &nbsp;<span className="p">+{p}</span></div></Fragment>})}</div>
    <p className="note">Points are taken from the existing scoring implementation documented in app.py; GAK does not alter the model. A raw score of 56 of 77 corresponds to a normalized score of 73.</p></Card>}

function RiskInner(){
  const s=useDataset(),[pick,setPick]=useState(null)
  return <><h1 className="ph">Risk score</h1><p className="pp">Explainable investigation-priority scoring. A risk score is a prioritization signal, not proof of compromise.</p>
  <Notice kind="warn"><b>Investigation priority, not proof of compromise.</b> A risk score ranks which detections to examine first. It does not establish that a compromise, payload execution or successful C2 occurred.</Notice>
  <Gate s={s}>{d=>{
    const r=d.records,sc=r.map(x=>x.risk_score).filter(x=>x!=null)
    if(!sc.length)return <><DsNotices d={d}/><Empty t="The selected dataset has no risk-scored detections" d="Choose “PCAP Ganna · scored case” or “Synthetic lab · validation” in the bar above to explore scoring."/><div style={{marginTop:16}}><Methodology/></div></>
    const ranked=r.filter(x=>x.risk_score!=null).sort((a,b)=>b.risk_score-a.risk_score),bins=Array.from({length:10},(_,i)=>[`${i*10}–${i*10+9}`,0])
    sc.forEach(v=>bins[Math.min(9,Math.floor(v/10))][1]++)
    const rr=riskRows(r),mean=sc.reduce((a,b)=>a+b,0)/sc.length,cols=['indicator','risk_score','risk_level','threat_type','match_type','evidence_source','conn_state','orig_bytes','resp_bytes'].filter(k=>ranked.some(x=>!miss(x[k])))
    return <><DsNotices d={d}/>
    <Kpis items={[['Average score',mean.toFixed(1),'of 100',CYAN],['Maximum score',Math.round(Math.max(...sc)),'highest priority in view',RISK_COLORS.High],['Scored records',fmt(sc.length),'detections with a score',TEAL],['High / Critical',fmt(lvCount(r,'High')+lvCount(r,'Critical')),'needs review first',RISK_COLORS.Critical]]}/>
    <div className="cols2"><Card t="Risk distribution" s="Detections per risk level."><VBars rows={rr} colors={rr.map(x=>RISK_COLORS[x[0]])}/></Card>
      <Card t="Score distribution" s="Histogram of normalized risk scores."><VBars rows={bins}/></Card></div>
    <Card t="Priority detections" s="Highest score first. Select a row to read the score explanation."><PagedTable rows={ranked} size={15} picked={pick} onPick={setPick} cols={cols.map(k=>[k,label(k),k==='risk_level'?x=><RiskBadge l={x.risk_level}/>:null,k==='indicator'])}/></Card>
    {pick!=null&&ranked[pick]&&<div style={{marginTop:14}}><RiskPanel rec={ranked[pick]}/></div>}
    <div style={{marginTop:16}}><Methodology/></div></>}}</Gate></>}
export function RiskPage(){const {ds}=useWS();return <RiskInner key={ds}/>}

// -------------------------------------------------------- IOC page add-on ---
export function IocSummary(){
  const s=useApi('/api/ws/ioc-summary');if(!s.data)return null;const o=s.data
  if(o.total==null)return <Empty t="IOC database unavailable" d={o.error||'The database could not be read.'}/>
  return <>{o.error&&<Notice kind="danger"><b>Database query warning:</b> {o.error}</Notice>}
    <Kpis items={[['IOC records',fmt(o.total),'rows in iocs table',TEAL],['IOC types',fmt(o.types.length),'distinct ioc_type values',CYAN],['Intelligence sources',fmt(o.sources.length),'contributing feeds',VIOLET],['Derived observables',o.derived!=null?fmt(o.derived):'—',o.derived!=null?'derived_observables table':'table not present',AMBER]]}/>
    <div className="cols2"><Card t="IOC type distribution" s="IP addresses, domains, URLs, hashes and any other types present."><Donut rows={o.types.map(x=>[String(x.ioc_type),x.count])} center={fmt(o.total)}/></Card>
      <Card t="Threat intelligence source distribution" s="Records contributed by each feed."><Bars rows={o.sources.map(x=>[x.source,x.count])}/></Card></div></>}

// -------------------------------------------------------- MITRE add-on ---
export function MitreMapping(){
  const s=useApi('/api/ws/mitre')
  return <><h2 className="sec">Evidence review · mitre/mapping.json</h2><p className="pp">Confirmed techniques, candidate hypotheses and unreviewed items are kept strictly apart.</p>
  <Gate s={s}>{d=>{
    if(d.status!=='ok'||!d.mapping)return <Empty t="MITRE mapping unavailable" d={`mitre/mapping.json ${({missing:'was not found',invalid:'is not valid JSON',unreadable:'could not be read'})[d.status]||'is unavailable'}. No techniques are shown or inferred.`}/>
    const m=d.mapping,sm=isObj(m.summary)?m.summary:{},conf=arr(m.confirmed_mappings),cand=arr(m.candidate_techniques).filter(isObj),rev=arr(m.detections_reviewed).filter(isObj),w=d.week4
    const tally={};rev.forEach(i=>{const k=String(i.mapping_status||'not_reviewed'),n=Number(i.detection_count);tally[k]=(tally[k]||0)+(isFinite(n)&&i.detection_count!=null?n:1)})
    const tr=Object.entries(tally).map(([k,v])=>[(STATUS_STYLE[k]||[k])[0],v]),tc=Object.keys(tally).map(k=>(STATUS_STYLE[k]||[0,'#91A3B5'])[1])
    return <><Kpis items={[['Detections reviewed',sm.total_detections_reviewed??'—','per mapping summary',CYAN],['Confirmed techniques',sm.confirmed_techniques??conf.length,'evidence-supported only',TEAL],['Candidate techniques',sm.candidate_techniques??cand.length,'hypotheses, not detections',VIOLET]]}/>
    <Notice kind="warn"><b>Mapping policy.</b> An IOC match alone is insufficient evidence to confirm an ATT&amp;CK technique. Only behavior supported by available telemetry may be mapped. Candidates are hypotheses.</Notice>
    {sm.conclusion&&<Notice kind="info"><b>Conclusion in mapping file:</b> {sm.conclusion}</Notice>}
    <div className="cols2"><Card t="Mapping overview" s="Reviewed detections grouped by mapping status.">{tr.length?<VBars rows={tr} colors={tc}/>:<Empty t="No reviewed detections in the mapping file"/>}</Card>
      <Card t="Status legend"><div className="stack" style={{gap:9}}>{[['confirmed','supported by observed behavior'],['candidate_only','hypothesis; more evidence required'],['not_confirmed','reviewed, behavior not established'],['not_reviewed','no review available']].map(([k,t])=><div key={k}><StatusBadge s={k}/> <span className="note">{t}</span></div>)}</div></Card></div>
    <Card t="Confirmed mappings" s="Only techniques confirmed by evidence appear here.">{conf.length?<AutoTable rows={conf.map(c=>isObj(c)?c:{mapping:c})}/>:<Empty t="No ATT&CK techniques are confirmed" d="The current mapping file confirms none. This is reported honestly; nothing is inferred from IOC matches."/>}</Card>
    <div style={{height:14}}/><Card t="Candidate techniques" s="Hypotheses for future investigation. Not detected behavior.">{cand.length?<div className="cols2" style={{margin:0}}>{cand.map((c,i)=><div className="panel" key={i}><div className="row" style={{justifyContent:'space-between'}}><span className="mono" style={{fontSize:15,color:CYAN}}>{c.technique_id}</span><Badge c={CYAN}>Candidate · hypothesis</Badge></div>
      <b>{c.technique_name}</b><p className="note" style={{margin:'2px 0 0'}}>{c.tactic}</p><div className="k" style={{marginTop:10}}>Evidence required to confirm</div><div style={{fontSize:13}}>{c.required_evidence||'Not specified'}</div></div>)}</div>:<Empty t="No candidate techniques recorded"/>}</Card>
    <div style={{height:14}}/><Card t="Evidence review" s="One entry per reviewed traffic group.">{!rev.length&&<Empty t="No evidence review entries"/>}
      {rev.map((i,n)=>{const k=String(i.mapping_status||'not_reviewed');return <Expander key={n} title={`${i.threat_type||'Review'} · ${i.indicator||''} · ${(STATUS_STYLE[k]||[k])[0]}`}>
        <div style={{marginBottom:8}}><StatusBadge s={k}/></div><Notice kind="info"><b>Evidence reason.</b> {i.reason||'No reason recorded.'}</Notice>
        <KVCard title="Supporting information" rec={i} keys={['threat_type','indicator','indicator_type','port','match_type','evidence_source','detection_count','connection_state','observed_orig_bytes','observed_resp_bytes','mitre_techniques']}/></Expander>})}</Card>
    {w&&<Expander title="Week 4 scanning-candidate report (separate evidence file, not used by the datasets above)">
      <Notice kind="warn">This report comes from a different evidence set than the PCAP Ganna review above. It is shown separately and is never merged with it. Every group is <b>candidate only</b>.</Notice>
      <Kpis items={[['Wazuh alerts',Number.isInteger(w.total_wazuh_alerts)?fmt(w.total_wazuh_alerts):'—','in this report',CYAN],['Scanning groups',w.scanning_candidate_groups??'—','candidate groups',VIOLET],['Alerts linked to candidate',Number.isInteger(w.alerts_associated_with_T1595)?fmt(w.alerts_associated_with_T1595):'—',arr(w.candidate_techniques).join(', '),AMBER],['Confirmed techniques',w.confirmed_techniques??'—','per this report',TEAL]]}/>
      {['dataset','mapping_policy'].filter(k=>w[k]).map(k=><p className="note" key={k}>{label(k)}: {w[k]}</p>)}
      {w.groups?.length>0&&<><p className="note">Top groups by alert count (showing up to 25 of {w.groups_total}; match ID lists omitted)</p><AutoTable rows={w.groups}/></>}</Expander>}</>}}</Gate></>}

// -------------------------------------------------------- Wazuh add-on ---
function WazuhInner({d}){
  const rows=d.rows,[f,setF]=useState({rule_id:null,risk_level:null,mitre_review:null}),[q,setQ]=useState(''),[pick,setPick]=useState(null),ref=useRef()
  const ioc=useApi('/api/ws/ioc-summary')
  const reviewed=rows.filter(x=>x.mitre_review!=='not_reviewed').length,scored=rows.filter(x=>x.risk_score!=null).length,uniq=new Set(rows.map(x=>x.match_id).filter(Boolean)).size
  const ok=(k,x)=>!f[k]||f[k].has(String(x[k])),t=q.trim().toLowerCase()
  const vis=rows.filter(x=>ok('rule_id',x)&&ok('risk_level',x)&&ok('mitre_review',x)&&(!t||matches(x,t,'idx')))
  const opt=k=>[...new Set(rows.map(x=>String(x[k]||'')))].sort(),sel=pick!=null?vis[pick]:null
  const reasons=useMemo(()=>{const m={};rows.filter(x=>x.mitre_reason).forEach(x=>{const k=[x.threat_type,x.mitre_review,x.mitre_reason].join('\u0001');m[k]=(m[k]||0)+1})
    return Object.entries(m).map(([k,n])=>{const [a,b,c]=k.split('\u0001');return {'Threat Type':a,'MITRE Review':b,'MITRE Reason':c,Alerts:n}}).sort((a,b)=>b.Alerts-a.Alerts)},[rows])
  const ruleCounts=count(rows,x=>x.rule_id),lv=count(rows,x=>x.risk_level||'Unscored'),ms=d.mitre_summary
  return <>
    <Notice kind="warn"><b>Offline evidence mode.</b> This section reads Wazuh alerts that were exported from a Wazuh Manager test and saved locally. GAK does not hold a live connection to any Wazuh Manager and does not query it.</Notice>
    {d.alerts_status==='missing'?<Notice kind="danger"><b>Missing Wazuh alerts evidence:</b> <code>{d.wazuh_dir}/ganna_pcap_wazuh_alerts.jsonl</code></Notice>:d.alerts_status!=='ok'?<Notice kind="danger"><b>Wazuh alerts file could not be read</b> ({d.alerts_status}).</Notice>:<Notice kind="ok">Loaded <b>{fmt(d.total_alerts)}</b> exported Wazuh alert(s) from local evidence.{d.truncated&&' Showing the first 5,000.'}</Notice>}
    {d.enriched_status==='missing'?<Notice kind="info">MITRE enrichment file not found. Per-alert MITRE reviews will show as <b>not reviewed</b>.</Notice>:d.enriched_status!=='ok'&&<Notice kind="danger">MITRE enrichment file could not be read ({d.enriched_status}).</Notice>}
    {d.parse_errors>0&&<Notice kind="warn">Skipped <b>{d.parse_errors}</b> invalid JSONL record(s).</Notice>}
    <div className="pipe">{[['1','IOC Matching',`${fmt(uniq)} unique matches`],['2','Risk Scoring',`${fmt(scored)} scored alerts`],['3','Wazuh Alerts',`${fmt(d.total_alerts)} exported alerts`],['4','MITRE Evidence Review',`${fmt(reviewed)} reviewed · ${d.confirmed_ids.length} confirmed`]].map(([n,a,b])=><div className="step" key={n}><div className="n">STEP {n}</div><div className="t">{a}</div><div className="c">{b}</div></div>)}</div>
    <Kpis items={[['Wazuh alerts',fmt(d.total_alerts),'exported, offline',CYAN],['Unique IOC matches',fmt(uniq),'distinct match IDs',TEAL],['High-risk alerts',fmt(rows.filter(x=>x.risk_level==='High').length),'risk level High',RISK_COLORS.High],['MITRE reviews',fmt(reviewed),'alerts with a review',VIOLET],['Confirmed MITRE IDs',fmt(d.confirmed_ids.length),'evidence-supported',TEAL]]}/>
    {!rows.length?<Empty t="No exported alerts to display" d={`Copy the evidence files into ${d.wazuh_dir}/ and press Reload.`}/>:<>
      <Card t="Wazuh alerts" s="Filter exported alerts by rule, risk level and MITRE review status."><div className="filters">
        <ChipFilter label="Wazuh rule" options={opt('rule_id')} value={f.rule_id} onChange={v=>{setF({...f,rule_id:v});setPick(null)}}/>
        <ChipFilter label="Risk level" options={opt('risk_level')} value={f.risk_level} onChange={v=>{setF({...f,risk_level:v});setPick(null)}}/>
        <ChipFilter label="MITRE review" options={opt('mitre_review')} value={f.mitre_review} onChange={v=>{setF({...f,mitre_review:v});setPick(null)}}/>
        <input placeholder="Search IOC, IP, match ID or threat" value={q} onChange={e=>{setQ(e.target.value);setPick(null)}} aria-label="Search alerts"/></div></Card>
      <div style={{height:14}}/><Card t="Alerts" s={`Showing ${fmt(vis.length)} of ${fmt(rows.length)} exported alerts. Select a row to investigate.`}>
        {vis.length?<><PagedTable rows={vis} size={15} picked={pick} onPick={i=>{setPick(i);setTimeout(()=>ref.current?.scrollIntoView?.({behavior:'smooth'}),50)}}
          cols={[['time','Wazuh Time'],['match_id','Match ID',null,1],['indicator','Indicator',null,1],['source','IOC Source'],['threat_type','Threat Type'],['risk_score','Risk Score'],['risk_level','Risk Level',x=><RiskBadge l={x.risk_level}/>],['rule_id','Rule ID',null,1],['alert_level','Alert Level'],['mitre_review','MITRE Review',x=><StatusBadge s={x.mitre_review}/>]]}/>
          <div style={{marginTop:12}}><button className="btn ghost" onClick={()=>download('wazuh_ioc_mitre_filtered.csv',vis.map(({idx,data,rule,...x})=>x))}>⇩ Export filtered alerts (CSV)</button></div></>:<Empty t="No alerts match the current filters"/>}</Card>
      <div className="cols2"><Card t="Alerts by Wazuh rule"><VBars rows={ruleCounts}/></Card>
        <Card t="Alert risk distribution"><Donut rows={lv} colors={lv.map(x=>RISK_COLORS[x[0]]||'#91A3B5')} center={rows.length}/></Card></div>
      <div ref={ref}>{sel&&<section style={{marginTop:10}}><h2 className="sec" style={{marginTop:0}}>Alert investigation</h2>
        <div className="row"><span className="big">{sel.indicator}</span><RiskBadge l={sel.risk_level}/><Badge c={CYAN}>Rule {sel.rule_id}</Badge><StatusBadge s={sel.mitre_review}/></div>
        <div className="cols2"><div className="stack"><KVCard title="1 · IOC information" rec={sel.data} keys={['match_id','indicator','ioc_value','indicator_type','source','confidence','threat_type','malware','match_type','ioc_first_seen']}/>
          <KVCard title="2 · Network evidence" rec={sel.data} keys={['evidence_source','src_ip','dst_ip','port','protocol','domain','uid','conn_state','orig_bytes','resp_bytes']}/></div>
        <div className="stack"><KVCard title="3 · Wazuh rule" rec={sel.rule} keys={['id','level','description','groups','fired_times','agent','manager','wazuh_time','location']}/>
          <Card t="5 · MITRE evidence review"><div style={{marginBottom:8}}><StatusBadge s={sel.mitre_review}/></div><div style={{fontSize:13}}>{sel.mitre_reason||'No per-alert review loaded.'}</div>
            <p className="note">{sel.confirmed_mitre?'Confirmed technique IDs: '+sel.confirmed_mitre:'No confirmed ATT&CK technique is attributed to this alert.'}</p></Card></div></div>
        <RiskPanel rec={sel.data}/></section>}</div></>}
    <h2 className="sec">MITRE correlation</h2><p className="pp">Candidate techniques are investigation hypotheses, not confirmed detections.</p>
    <Kpis items={[['Reviewed detections',ms.total_detections_reviewed??'—','mapping file',CYAN],['Candidate techniques',d.candidates.length,'global, not per alert',VIOLET],['Confirmed techniques',ms.confirmed_techniques??d.confirmed_ids.length,'evidence-supported',TEAL]]}/>
    {d.candidates.length>0&&<><AutoTable rows={d.candidates}/><p className="note">Candidates are not assigned to individual alerts; each lists the evidence still required.</p></>}
    {reasons.length>0&&<><p style={{fontWeight:600,marginTop:16}}>Evidence review reasons</p><AutoTable rows={reasons}/></>}
    {d.reviewed_groups.length>0&&<Expander title="MITRE reviewed traffic groups"><AutoTable rows={d.reviewed_groups}/></Expander>}
    <h2 className="sec">IOC database summary</h2><p className="pp">Local SQLite IOC database. This is not a live threat feed.</p>
    {ioc.data?.total==null?<Empty t="IOC database unavailable" d={ioc.data?.error||ioc.err}/>:<div className="cols2"><Kpis items={[['Total IOC records',fmt(ioc.data.total),'in SQLite',TEAL]]}/><AutoTable rows={ioc.data.sources.map(x=>({Source:x.source,Records:x.count}))}/></div>}
    <h2 className="sec">Integration evidence &amp; configuration</h2><p className="pp">Saved snapshots and configuration copied from the Wazuh test setup.</p>
    <AutoTable rows={d.evidence}/>
    <Expander title="Wazuh Manager status (saved snapshot, not live)">{!d.manager_status?<p className="note">File not found: wazuh/evidence/manager_status.txt</p>:<>{d.manager_status.active&&<p className="note">Snapshot line: {d.manager_status.active}</p>}<Code>{d.manager_status.text}</Code></>}</Expander>
    <p className="note">Archived synthetic test events (saved snapshot): {d.archived_count??'not available'}</p>
    {d.configs.map(c=><Expander key={c.path} title={c.title}>{c.text==null?<p className="note">File not found: {c.path}</p>:<Code>{c.text}</Code>}</Expander>)}</>}

export function WazuhWorkspace(){
  const s=useApi('/api/ws/wazuh')
  return <section style={{marginTop:40}}><h2 className="sec" style={{marginTop:0}}>SOC correlation &amp; investigation</h2><p className="pp">IOC matches correlated with exported Wazuh alerts, risk scores and MITRE evidence review.</p><Gate s={s}>{d=><WazuhInner d={d}/>}</Gate></section>}
