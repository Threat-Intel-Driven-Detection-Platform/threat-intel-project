import {useEffect,useMemo,useState} from 'react'
import {D,EV,IOC,SPAN,fmt,lvl,ts,cnt,STATE} from './lib.js'
import Replay from './Replay.jsx'
import {Sources,Mitre,Wazuh,Report} from './Pages2.jsx'
import {WS} from './wsui.jsx'
import {DatasetBar,DatasetOverview,DetectionAlerts,IocSummary,RiskPage} from './Workspace.jsx'

const Pill=({l})=><span className={'pill '+l}>{l}</span>
const Bars=({rows,fmtK=k=>k})=>{const m=Math.max(...rows.map(r=>r[1]));return <div className="bars">{rows.map(([k,v])=>
  <div className="bar" key={k}><span>{fmtK(k)}</span><i><b style={{width:Math.max(2,v/m*100)+'%'}}/></i><em>{fmt(v)}</em></div>)}</div>}
const Stat=({v,l,n})=><div className="stat"><strong>{v}</strong><span>{l}</span>{n&&<small>{n}</small>}</div>
const Drawer=({open,onClose,children})=>{useEffect(()=>{const f=e=>e.key==='Escape'&&onClose();addEventListener('keydown',f);return()=>removeEventListener('keydown',f)},[onClose])
  return <><div className={'veil'+(open?' o':'')} onClick={onClose}/><aside className={'drawer'+(open?' o':'')}><button className="x" onClick={onClose}>Close</button>{open&&children}</aside></>}
const KV=({rows})=><dl className="kv">{rows.map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>

function Lookup(){
  const [q,setQ]=useState(''),ip=q.trim(),o=IOC[ip],evs=useMemo(()=>o?EV.filter(e=>e.ioc===ip):[],[ip,o])
  return <div className="lookup"><label htmlFor="ip">Check an address</label>
    <input id="ip" value={q} onChange={e=>setQ(e.target.value)} placeholder={D.iocs[0].ioc} spellCheck="false"/>
    {ip&&(o?<p className="res hit"><b>{ip}</b> is listed by {o.src}. It appears in {fmt(o.n)} connections, top state {STATE[cnt(evs,e=>e.st)[0][0]]||'unknown'}, highest priority <Pill l={lvl(o.mx)}/>.</p>
      :<p className="res">Not among the {D.iocs.length} matched addresses in this capture. That doesn’t make it safe.</p>)}
    {!ip&&<p className="res">Try <button className="lnk" onClick={()=>setQ(D.iocs[0].ioc)}>{D.iocs[0].ioc}</button>, the most active address in this capture.</p>}</div>}



function DynamicMitre({result}){
  const [page,setPage]=useState(0)
  useEffect(()=>setPage(0),[result?.upload_id])

  if(!result)return null

  if(result.mitre_status!=='completed'){
    return <section className="panel">
      <h2>Dynamic MITRE analysis</h2>
      <div className="notice warn">
        MITRE analysis unavailable.
        {result.mitre_error}
      </div>
    </section>
  }

  const m=result.mitre
  const groups=m.groups||[]
  const pages=Math.max(1,Math.ceil(groups.length/20))

  return <section className="panel"
    style={{margin:'18px 0',padding:18}}>
    <h2>Dynamic MITRE ATT&amp;CK</h2>
    <p className="note">
      Capture: {result.filename} |
      Upload ID: {result.upload_id}
    </p>
    <div className="band">
      <Stat v={fmt(m.total_input_alerts||0)}
        l="Network observations"/>
      <Stat v={fmt(m.candidate_technique_count||0)}
        l="Candidate techniques"/>
      <Stat v={fmt(m.candidate_groups_total||0)}
        l="Behavior groups"/>
      <Stat v={fmt(m.confirmed_techniques||0)}
        l="Confirmed techniques"/>
    </div>

    <div className="notice warn">
      Evidence-based candidates, not confirmed attacks.
      Source: Zeek PCAP evidence, not live Wazuh alerts.
      {!m.direction_configured&&
        ' Internal network boundaries are not configured; scanning direction classification is provisional.'}
    </div>

    {groups.length===0&&<p className="note">
      No supported candidate behaviors were found
      in this capture.
    </p>}

    {groups.slice(page*20,page*20+20).map(g=>
      <details key={g.group_id}
        style={{padding:12,borderBottom:'1px solid #334155'}}>
        <summary>
          <b>{g.technique_id}</b> - {g.technique_name}
          {' | '}{g.event_count} observations
          {' | Candidate only'}
        </summary>
        <p>{g.mapping_reason}</p>
        <p className="note">Tactic: {g.tactic}</p>
        <pre style={{whiteSpace:'pre-wrap',
          overflowWrap:'anywhere'}}>
          {JSON.stringify(g.evidence,null,2)}
        </pre>
      </details>
    )}

    {pages>1&&<div className="pager">
      <button className="btn ghost"
        disabled={page===0}
        onClick={()=>setPage(p=>p-1)}>Previous</button>
      <span>{page+1} / {pages}</span>
      <button className="btn ghost"
        disabled={page+1>=pages}
        onClick={()=>setPage(p=>p+1)}>Next</button>
    </div>}
  </section>
}

function PcapUpload({onAnalyzed,activeRun}){
  const [file,setFile]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[result,setResult]=useState(activeRun||null)
  useEffect(()=>{if(activeRun)setResult(activeRun)},[activeRun])
  const submit=async()=>{
    if(!file)return
    setBusy(true);setError('');setResult(null)
    try{
      const body=new FormData();body.append('file',file)
      const response=await fetch('/api/pcap/upload',{method:'POST',body})
      const data=await response.json()
      if(!response.ok)throw new Error(data.detail||`Upload failed (${response.status})`)
      setResult(data);onAnalyzed(data)
    }catch(e){setError(e.message||'PCAP upload failed')}
    finally{setBusy(false)}
  }
  return <section className="panel" style={{margin:'18px 0',padding:18}}>
    <div style={{display:'flex',justifyContent:'space-between',alignItems:'center',gap:12,flexWrap:'wrap'}}>
      <div><h2 style={{margin:'0 0 5px'}}>Analyze a new PCAP</h2><p className="note" style={{margin:0}}>Upload .pcap or .pcapng. Zeek extracts network logs and GAK matches IPs against your local IOC database.</p></div>
      <span className="tag">New capture</span>
    </div>
    <div style={{display:'flex',gap:10,alignItems:'center',flexWrap:'wrap',marginTop:14}}>
      <input type="file" accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap" onChange={e=>{setFile(e.target.files?.[0]||null);setResult(null);setError('')}}/>
      <button className="btn" disabled={!file||busy} onClick={submit}>{busy?'Analyzing with Zeek…':'Upload & Analyze'}</button>
      {file&&<span className="note">{file.name} · {(file.size/1024/1024).toFixed(2)} MB</span>}
    </div>
    {error&&<div className="notice danger" style={{marginTop:12}}>{error}</div>}
    {result&&<div style={{marginTop:16}}>
      <DynamicMitre result={result}/>
      <div className="band">
        <Stat v={fmt(result.log_records?.conn||0)} l="Connections parsed"/>
        <Stat v={fmt(result.detection_events||0)} l="IOC matches"/>
        <Stat v={fmt(result.unique_matched_iocs||0)} l="Unique matched IOCs"/>
        <Stat v={fmt(result.unique_matched_connections||0)} l="Matched connections"/>
      </div>
      <p className="note">Upload ID: <code>{result.upload_id}</code> · DNS records: {fmt(result.log_records?.dns||0)} · HTTP records: {fmt(result.log_records?.http||0)}</p>
      <div className="notice warn"><b>Risk scoring not run.</b> {result.scoring_note}</div>
      {result.detections?.length>0?<div style={{overflowX:'auto',marginTop:12}}><table><thead><tr><th>IOC</th><th>Source IP</th><th>Destination IP</th><th>Match field</th><th>IOC feed</th><th>Confidence</th></tr></thead><tbody>{result.detections.slice(0,20).map((d,i)=><tr key={i}><td><code>{d.indicator}</code></td><td>{d.src_ip}</td><td>{d.dst_ip}</td><td>{d.matched_field}</td><td>{d.source||'—'}</td><td>{d.confidence??'—'}</td></tr>)}</tbody></table><p className="note">Showing up to 20 of {fmt(result.detections.length)} matches. Full result is saved in the project under results/gak_pcap_uploads/{result.upload_id}/.</p></div>:<p className="note">No IP IOC matches were found in this capture. This does not mean the traffic is benign; this upload adapter currently matches IP indicators only.</p>}
    </div>}
  </section>
}

function Home({go,onAnalyzed,activeRun}){
  const c=D.cov,med=EV.filter(e=>e.r>=25).length,sf=EV.filter(e=>e.st==='SF').length
  const B=SPAN/48,tl=Array.from({length:49},()=>[0,0]);EV.forEach(e=>tl[Math.floor(e.t/B)][e.r>=25?1:0]++)
  const M=Math.max(...tl.map(a=>a[0]+a[1]))
  return <>
  <PcapUpload onAnalyzed={onAnalyzed} activeRun={activeRun}/>
  <section className="hero"><div className="hero-t"><h1>See which threat-feed addresses touched your network.</h1>
    <p>GAK lines up {fmt(c.original_ioc_records)} indicators from public threat feeds with your Zeek logs, scores every match, and keeps the evidence next to it.</p>
    <div className="cta"><button className="btn" onClick={()=>go('scan')}>Scan a connection log</button><button className="btn ghost" onClick={()=>go('cases')}>Open investigations</button></div></div>
    <Lookup/><Replay/></section>
  <section className="band"><Stat v={fmt(c.detection_events)} l="matched connections" n={`across ${fmt(c.log_records.conn)} logged`}/>
    <Stat v={c.unique_matched_iocs} l="listed addresses seen" n={`of ${fmt(c.original_ioc_records)} indicators`}/>
    <Stat v={fmt(med)} l="medium priority" n="none high or critical"/>
    <Stat v={fmt(sf)} l="completed connections" n={(sf/EV.length*100).toFixed(1)+'% of matches'}/></section>
  <section className="two"><div className="panel"><h2>Matches over time</h2>
    <svg viewBox="0 0 98 30" preserveAspectRatio="none" className="tl">{tl.map((a,i)=>{const h0=a[0]/M*28,h1=a[1]/M*28
      return <g key={i}><rect x={i*2+.2} y={29-h0} width="1.6" height={h0} fill="var(--teal)"/><rect x={i*2+.2} y={29-h0-h1} width="1.6" height={h1} fill="var(--signal)"/></g>})}</svg>
    <p className="note"><i className="d on"/>Medium <i className="d t"/>Low · {ts(0)} to {ts(SPAN)}</p></div>
    <div className="panel"><h2>What happened to those connections</h2><Bars rows={cnt(EV,e=>e.st).slice(0,6)} fmtK={k=>STATE[k]||k}/>
    <p className="note">Most were rejected or unanswered, which is what scanning looks like.</p></div>
    <div className="panel"><h2>Ports targeted</h2><Bars rows={cnt(EV,e=>e.dp).slice(0,7)}/></div>
    <div className="panel"><h2>Logs read</h2><Bars rows={Object.entries(c.log_records)} fmtK={k=>k+'.log'}/></div></section>
  <DatasetOverview/>
  <p className="foot">A match is a lead, not a verdict. Scores rank what to look at first and don’t prove compromise.</p></>}

function Detections({open}){
  const [q,setQ]=useState(''),[lv,setLv]=useState(''),[s,setS]=useState(''),[pg,setPg]=useState(0),[desc,setDesc]=useState(true)
  const a=useMemo(()=>{const r=EV.filter(e=>(!lv||e.l===lv)&&(!s||e.st===s)&&(!q||(e.ioc+e.peer+e.dp).includes(q.trim())));return desc?[...r].reverse():r},[q,lv,s,desc])
  const n=Math.max(1,Math.ceil(a.length/30)),p=Math.min(pg,n-1)
  const dl=()=>{const t='time,address,peer,port,state,score\n'+a.map(e=>[ts(e.t),e.ioc,e.peer,e.dp,e.st,e.r].join(',')).join('\n'),l=document.createElement('a');l.href=URL.createObjectURL(new Blob([t]));l.download='gak-matches.csv';l.click()}
  return <><h1 className="ph">Detections</h1><p className="pp">Every connection that involved a listed address.</p>
  <div className="tools"><input placeholder="Search address or port" value={q} onChange={e=>{setQ(e.target.value);setPg(0)}}/>
    <select value={lv} onChange={e=>{setLv(e.target.value);setPg(0)}}><option value="">Any priority</option><option>Medium</option><option>Low</option></select>
    <select value={s} onChange={e=>{setS(e.target.value);setPg(0)}}><option value="">Any outcome</option>{[...new Set(EV.map(e=>e.st))].map(x=><option key={x} value={x}>{STATE[x]||x}</option>)}</select>
    <button className="btn ghost" onClick={dl}>Download CSV</button></div>
  <div className="tw"><table><thead><tr><th onClick={()=>setDesc(!desc)} className="sortable">Time {desc?'↓':'↑'}</th><th>Listed address</th><th>Your host</th><th>Port</th><th>Outcome</th><th>Priority</th></tr></thead>
  <tbody>{a.slice(p*30,p*30+30).map(e=><tr key={e.i} onClick={()=>open(e)} tabIndex="0" onKeyDown={x=>x.key==='Enter'&&open(e)}><td>{ts(e.t)}</td><td>{e.ioc}</td><td>{e.peer}</td><td>{e.dp}</td><td>{STATE[e.st]||e.st}</td><td>{e.r} <Pill l={e.l}/></td></tr>)}</tbody></table></div>
  <div className="pager"><button className="btn ghost" disabled={p===0} onClick={()=>setPg(p-1)}>Previous</button><span>Page {p+1} of {n} · {fmt(a.length)} matches</span><button className="btn ghost" disabled={p>=n-1} onClick={()=>setPg(p+1)}>Next</button></div></>}

function Indicators({open}){
  const [q,setQ]=useState(''),[type,setType]=useState(''),[source,setSource]=useState('')
  const [page,setPage]=useState(1),[data,setData]=useState(null),[err,setErr]=useState(''),[loading,setLoading]=useState(false)
  useEffect(()=>{
    let alive=true
    setLoading(true);setErr('')
    const params=new URLSearchParams({page:String(page),page_size:'50'})
    if(q.trim())params.set('q',q.trim())
    if(type)params.set('ioc_type',type)
    if(source)params.set('source',source)
    fetch('/api/iocs?'+params.toString())
      .then(r=>{if(!r.ok)throw new Error('API unavailable');return r.json()})
      .then(v=>{if(alive)setData(v)})
      .catch(()=>{if(alive){setData(null);setErr('Full SQLite inventory is unavailable. Start the GAK API and verify the database path. Showing only matched indicators from the selected capture below.') }})
      .finally(()=>{if(alive)setLoading(false)})
    return ()=>{alive=false}
  },[q,type,source,page])
  const fallback=D.iocs.filter(o=>o.ioc.includes(q.trim())).slice(0,120)
  const rows=data?.items||fallback
  const total=data?.total??fallback.length
  const pages=Math.max(1,Math.ceil(total/(data?.page_size||120)))
  return <>
    <h1 className="ph">IOC intelligence</h1>
    <p className="pp">{data?`${fmt(total)} indicators in the complete SQLite inventory.`:`${D.iocs.length} matched indicators in this capture (fallback view).`}</p>
    <IocSummary/>
    <div className="tools">
      <input placeholder="Search IOC, malware, threat type or tag" value={q} onChange={e=>{setQ(e.target.value);setPage(1)}}/>
      {data&&<><select value={type} onChange={e=>{setType(e.target.value);setPage(1)}}><option value="">All IOC types</option>{data.filters.types.map(x=><option key={x}>{x}</option>)}</select>
      <select value={source} onChange={e=>{setSource(e.target.value);setPage(1)}}><option value="">All sources</option>{data.filters.sources.map(x=><option key={x}>{x}</option>)}</select></>}
    </div>
    {err&&<p className="note">{err}</p>}
    {loading&&<p className="note">Loading IOC inventory…</p>}
    <div className="tw"><table><thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Threat</th><th>Confidence</th><th>Last seen</th></tr></thead>
    <tbody>{rows.map((o,i)=><tr key={o.id||o.ioc||i} onClick={()=>open(o)} tabIndex="0" onKeyDown={x=>x.key==='Enter'&&open(o)}>
      <td className="mono">{o.ioc}</td><td>{o.ioc_type||'IP'}</td><td>{o.source||o.src}</td><td>{(o.threat_type||o.tt||'').replace(/_/g,' ')}</td>
      <td>{o.confidence??o.mx??'—'}</td><td>{o.last_seen||'—'}</td></tr>)}</tbody></table></div>
    <div className="pager"><button className="btn ghost" disabled={!data||page<=1} onClick={()=>setPage(p=>p-1)}>Previous</button>
      <span>Page {page} of {data?pages:1} · {fmt(total)} indicators</span>
      <button className="btn ghost" disabled={!data||page>=pages} onClick={()=>setPage(p=>p+1)}>Next</button></div>
    {!data&&<><h2 className="sec">Feed coverage for selected capture</h2><div className="panel"><Bars rows={Object.entries(D.cov.coverage_by_type).map(([k,v])=>[k,v.total]).sort((a,b)=>b[1]-a[1])}/>
      <p className="note">{fmt(D.cov.coverage.checked)} checked, {fmt(D.cov.coverage.matched)} matched, {fmt(D.cov.coverage.unsupported)} not matchable with the logs available, {D.cov.coverage.invalid} invalid.</p></div></>}
  </>
}

function Cases({open}){return <><h1 className="ph">Investigations</h1><p className="pp">{D.inv.length} cases with the evidence, the expected Wazuh rule and the analyst’s conclusion.</p>
  <div className="cards">{D.inv.map(v=><button key={v.id} className="case" onClick={()=>open(v)}><span><b>{v.ind}</b><Pill l={v.rl}/></span><small>{v.tt.replace(/_/g,' ')} · {v.src}</small><small>Port {v.port} · {v.ev.connection_state} · rule {v.wr}</small><em>ATT&CK: {v.mitre.replace('_',' ')}</em></button>)}</div></>}

function Scan(){
  const [r,setR]=useState(null),[err,setErr]=useState('')
  const run=async f=>{setErr('');setR(null);if(!f)return;const t=await f.text(),L=t.split('\n');let cols=null,rows=0,hits={}
    for(const l of L){if(!l)continue;if(l.startsWith('#fields')){cols=l.split('\t').slice(1);continue}if(l[0]==='#')continue
      let a,b;if(l[0]==='{'){try{const j=JSON.parse(l);a=j['id.orig_h'];b=j['id.resp_h']}catch{continue}}else if(cols){const p=l.split('\t');a=p[cols.indexOf('id.orig_h')];b=p[cols.indexOf('id.resp_h')]}else continue
      rows++;for(const ip of [a,b])if(IOC[ip])hits[ip]=(hits[ip]||0)+1}
    if(!rows)return setErr('No connection records found. Upload a Zeek conn.log (tab-separated or JSON).')
    setR({rows,hits:Object.entries(hits).sort((x,y)=>y[1]-x[1]),name:f.name})}
  return <><h1 className="ph">Scan a connection log</h1><p className="pp">Drop a Zeek conn.log. It’s read in your browser and never uploaded. Addresses are checked against the {D.iocs.length} indicators from this capture.</p>
  <label className="drop"><input type="file" onChange={e=>run(e.target.files[0])}/><b>Choose conn.log</b><span>or drag it here</span></label>
  {err&&<p className="res">{err}</p>}
  {r&&<div className="panel"><h2>{r.name}</h2><p>{fmt(r.rows)} connections read, <b>{r.hits.length}</b> listed addresses found.</p>{r.hits.length>0?<Bars rows={r.hits.slice(0,15)}/>:<p className="note">No matches against this indicator set. For full coverage run the Python pipeline against the complete database.</p>}</div>}</>}

function How(){const S=[['Collect','Indicators are pulled from OTX, ThreatFox, URLhaus and Blocklist.de, normalised, and stored with their original source.'],['Parse','PCAP files become Zeek logs. Connections, DNS, HTTP and files are parsed and checked for quality.'],['Match','Each log field is compared with the indicators, aware of direction, so a listed address as sender or receiver is kept distinct.'],['Score','Confidence, threat type, match type and observed traffic add up to a 0 to 100 priority. Every point is explained.'],['Investigate','Matches become cases with evidence, expected Wazuh rules and MITRE ATT&CK mapping only when behaviour is confirmed.']]
  return <><h1 className="ph">How it works</h1><p className="pp">From threat feeds and packet captures to evidence-backed cases.</p>
  <ol className="steps">{S.map(s=><li key={s[0]}><h3>{s[0]}</h3><p>{s[1]}</p></li>)}</ol>
  <div className="two"><div className="panel"><h2>Priority score</h2><Bars rows={[['Match type, up to',20],['Confidence, up to',30],['Observed traffic, up to',15],['Threat type, up to',12]]}/><p className="note">Low under 25, Medium 25 to 49, High 50 to 74, Critical 75 and above.</p></div>
  <div className="panel"><h2>ATT&amp;CK and Wazuh</h2><p>A listed address plus an unanswered connection isn’t enough to name a technique, so all {D.inv.length} cases are marked not confirmed.</p><p>In the synthetic validation run, 5 of 5 events raised Wazuh alerts. Real-capture alerts haven’t been verified one by one.</p></div></div></>}

function DetSwitch({open}){
  const [m,setM]=useState('ds')
  return <><div className="tabs"><button className={m==='ds'?'on':''} onClick={()=>setM('ds')}>Dataset alerts</button><button className={m==='cap'?'on':''} onClick={()=>setM('cap')}>Zeek capture (snapshot)</button></div>
    {m==='ds'?<><h1 className="ph">Detection alerts</h1><p className="pp">Search, filter and inspect IOC matches together with their network evidence and risk reasoning.</p><DetectionAlerts/></>:<Detections open={open}/>}</>}


function DynamicRisk({result}){
  const [level,setLevel]=useState('All')
  const [page,setPage]=useState(0)

  useEffect(()=>{
    setPage(0)
    setLevel('All')
  },[result?.upload_id])

  if(!result)return <div className="panel">
    Upload a PCAP from Overview first.
  </div>

  if(result.scoring_status!=='completed'){
    return <div className="notice warn">
      Risk scoring unavailable: {result.scoring_error||result.scoring_note}
    </div>
  }

  const rows=result.detections||[]
  const summary=result.risk_summary||{}
  const counts=summary.distribution||{}
  const filtered=rows.filter(
    d=>level==='All'||d.risk_level===level
  )
  const pages=Math.max(1,Math.ceil(filtered.length/20))

  return <section className="panel"
    style={{marginTop:18,padding:18}}>
    <h2>Dynamic Risk Scoring</h2>
    <p className="note">
      Capture: {result.filename} | Upload ID: {result.upload_id}
    </p>

    <div className="band">
      <Stat v={fmt(summary.total_scored||0)} l="Scored detections"/>
      <Stat v={summary.average_score??'N/A'} l="Average risk score"/>
    </div>

    <div className="band">
      {['Low','Medium','High','Critical'].map(x=>
        <Stat key={x} v={fmt(counts[x]||0)} l={x}/>
      )}
    </div>

    <p className="note">
      Investigation priority, not probability of compromise.
    </p>

    <select value={level} onChange={e=>{
      setLevel(e.target.value)
      setPage(0)
    }}>
      {['All','Low','Medium','High','Critical'].map(x=>
        <option key={x}>{x}</option>
      )}
    </select>

    <div style={{overflowX:'auto'}}>
      <table>
        <thead>
          <tr>
            <th>IOC</th><th>Source</th><th>Destination</th>
            <th>Risk score</th><th>Risk level</th><th>Explanation</th>
          </tr>
        </thead>
        <tbody>
          {filtered.slice(page*20,page*20+20).map((d,i)=>
            <tr key={i}>
              <td>{d.indicator||d.ioc_value}</td>
              <td>{d.src_ip}</td>
              <td>{d.dst_ip}</td>
              <td>{d.risk_score??'N/A'}</td>
              <td><Pill l={d.risk_level}/></td>
              <td>
                <details>
                  <summary>View evidence</summary>
                  {(d.risk_score_details?.reasons||[]).map((r,j)=>
                    <p key={j}>{r}</p>
                  )}
                </details>
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>

    {!filtered.length&&<p>No matching detections.</p>}

    <div className="pager">
      <button className="btn ghost" disabled={page===0}
        onClick={()=>setPage(p=>p-1)}>Previous</button>
      <span>{page+1} / {pages}</span>
      <button className="btn ghost" disabled={page+1>=pages}
        onClick={()=>setPage(p=>p+1)}>Next</button>
    </div>
  </section>
}

export default function App(){
  const [latestRun,setLatestRun]=useState(null)
  const [runLoading,setRunLoading]=useState(false)
  const [runError,setRunError]=useState('')

  useEffect(()=>{
    const id=localStorage.getItem('gak_active_upload')
    if(!id)return
    let active=true
    setRunLoading(true)

    fetch('/api/pcap/'+encodeURIComponent(id))
      .then(async r=>{
        if(!r.ok)throw new Error('Saved analysis unavailable')
        return r.json()
      })
      .then(data=>{
        if(active)setLatestRun(current=>current||data)
      })
      .catch(e=>{
        if(active)setRunError(e.message)
      })
      .finally(()=>{
        if(active)setRunLoading(false)
      })

    return ()=>{active=false}
  },[])

  const selectRun=data=>{
    localStorage.setItem(
      'gak_active_upload',
      data.upload_id
    )
    setRunError('')
    setLatestRun(data)
  }
  const [pg,setPg]=useState(location.hash.slice(1)||'home'),[sel,setSel]=useState(null),[ds,setDs]=useState('ganna'),[rk,setRk]=useState(0)
  const go=p=>{location.hash=p;setPg(p);scrollTo(0,0)}
  useEffect(()=>{const f=()=>setPg(location.hash.slice(1)||'home');addEventListener('hashchange',f);return()=>removeEventListener('hashchange',f)},[])
  const nav=[['home','Overview'],['detections','Detections'],['sources','Source IPs'],['iocs','IOC intelligence'],['mitre','MITRE ATT&CK'],['risk','Risk score'],['wazuh','Wazuh'],['cases','Investigations'],['report','Report'],['scan','Scan log']]
  const open=x=>setSel(x),P={home:<Home go={go} onAnalyzed={selectRun} activeRun={latestRun}/>,detections:<DetSwitch open={open}/>,iocs:<Indicators open={open}/>,cases:<Cases open={open}/>,scan:<Scan/>,how:<How/>,sources:<Sources/>,mitre:<>
      <h1 className="ph">MITRE ATT&amp;CK</h1>

      {runLoading&&
        <p className="note">Loading saved PCAP analysis...</p>}

      {runError&&!latestRun&&
        <div className="notice warn">{runError}</div>}

      {latestRun
        ? <DynamicMitre result={latestRun}/>
        : <div className="panel">
            <h2>No active PCAP analysis</h2>
            <p>Upload a PCAP to generate new MITRE results.</p>
            <button className="btn"
              onClick={()=>go('home')}>
              Analyze PCAP
            </button>
          </div>
      }

      <details className="panel"
        style={{marginTop:20,padding:18}}>
        <summary>
          Historical MITRE evidence
        </summary>
        <Mitre/>
      </details>
    </>,wazuh:<Wazuh/>,report:<Report/>,risk:<>
      <h1 className="ph">Risk Score</h1>
      <DynamicRisk result={latestRun}/>
      <details className="panel" style={{marginTop:20,padding:18}}>
        <summary>Historical Risk Scores</summary>
        <RiskPage/>
      </details>
    </>}
  return <WS.Provider value={{ds,setDs,rk,reload:()=>setRk(x=>x+1)}}><header className="top"><a className="brand" href="#home" onClick={()=>setPg('home')}><svg viewBox="0 0 32 32" width="26" height="26"><circle cx="16" cy="16" r="3.4" fill="var(--signal)"/><path d="M6 16a10 10 0 0 1 10-10M26 16a10 10 0 0 1-10 10M10.5 16a5.5 5.5 0 0 1 5.5-5.5M21.5 16a5.5 5.5 0 0 1-5.5 5.5" stroke="currentColor" strokeWidth="2.4" fill="none" strokeLinecap="round"/></svg>GAK</a>
    <nav>{nav.map(([k,l])=><a key={k} href={'#'+k} className={pg===k?'on':''} onClick={()=>setPg(k)}>{l}</a>)}</nav></header>
  <DatasetBar/>
  <main className={pg==='home'?'wide':'mid'}>{P[pg]||P.home}</main>
  <footer className="status"><i className="live"/>{D.cov.dataset}<span>{ts(0)} to {ts(SPAN)}</span><span>{fmt(EV.length)} events</span></footer>
  <Drawer open={!!sel} onClose={()=>setSel(null)}>{sel&&(sel.ev&&sel.id?<>
    <h2>{sel.ind}</h2><Pill l={sel.rl}/><KV rows={[['Case',sel.id],['Reported as',sel.tt.replace(/_/g,' ')],['Feed',sel.src],['Flow',`${sel.sip} to ${sel.dip}:${sel.port}`],['Zeek UID',sel.uid],['Connection',`${STATE[sel.ev.connection_state]||sel.ev.connection_state}, ${sel.ev.orig_bytes}/${sel.ev.resp_bytes} bytes`],['Wazuh rule',`${sel.wr}, level ${sel.wl}: ${sel.wd}`],['Alert verified',sel.wv?'Yes':'No, mapping only'],['ATT&CK',sel.mitre.replace('_',' ')]]}/>
    <h3>Why score {sel.rs}</h3><ul>{sel.rr.map(r=><li key={r}>{r}</li>)}</ul><h3>Conclusion</h3><p>{sel.concl}</p><p className="note">{sel.mr}</p></>
    :sel.ioc&&sel.t===undefined?<><h2>{sel.ioc}</h2><Pill l={lvl(sel.mx)}/><KV rows={[['Feed',sel.src],['Type',sel.ioc_type||'IP'],['Reported as',(sel.tt||sel.threat_type||'Unknown').replace(/_/g,' ')],['Connections',fmt(sel.n||0)],['Confidence',sel.confidence??'—'],['Last seen',sel.last_seen||'—']]}/><h3>Why this score</h3><ul>{(sel.reasons||[]).map(r=><li key={r}>{r}</li>)}</ul></>
    :<><h2>{sel.ioc}</h2><Pill l={sel.l}/><KV rows={[['Time',ts(sel.t)],['From',`${sel.src}:${sel.sp}`],['To',`${sel.dst}:${sel.dp}`],['Outcome',STATE[sel.st]||sel.st],['Bytes sent/received',`${sel.ob} / ${sel.rb}`],['Evidence','conn.log'],['Priority',sel.r+' of 100']]}/><p className="note">A match on this address shows contact, not compromise.</p></>)}</Drawer></WS.Provider>}
