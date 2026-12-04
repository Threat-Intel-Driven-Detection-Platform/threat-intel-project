import {useEffect,useMemo,useState} from 'react'
import {D,EV,fmt,cnt,lvl,ts,SPAN,STATE} from './lib.js'
import {Pill,Bars,Stat} from './ui.jsx'
import {MitreMapping,WazuhWorkspace} from './Workspace.jsx'
const Head=({t,p})=><><h1 className="ph">{t}</h1><p className="pp">{p}</p></>

export function Sources(){
  const net=useMemo(()=>{const m={};EV.forEach(e=>{const k=e.ioc.split('.').slice(0,3).join('.')+'.0/24',o=m[k]||(m[k]={k,ips:new Set(),n:0,sf:0});o.ips.add(e.ioc);o.n++;if(e.st==='SF')o.sf++});return Object.values(m).sort((a,b)=>b.n-a.n)},[])
  const top=cnt(EV,e=>e.ioc).slice(0,10),hosts=cnt(EV,e=>e.peer).slice(0,10),share=net.slice(0,5).reduce((s,o)=>s+o.n,0)/EV.length
  return <><Head t="Source IPs" p="Where the listed addresses come from, grouped by network, and which of your hosts they reached."/>
  <div className="band"><Stat v={net.length} l="networks (/24)" n={`${D.iocs.length} addresses`}/><Stat v={Math.round(share*100)+'%'} l="from the top 5 networks" n="activity is concentrated"/><Stat v={new Set(EV.map(e=>e.peer)).size} l="of your hosts contacted"/></div>
  <div className="two"><div className="panel"><h2>Most active networks</h2><div className="tw flat"><table><thead><tr><th>Network</th><th>Addresses</th><th>Events</th><th>Completed</th></tr></thead><tbody>{net.slice(0,12).map(o=><tr key={o.k}><td className="mono">{o.k}</td><td>{o.ips.size}</td><td>{fmt(o.n)}</td><td>{o.sf}</td></tr>)}</tbody></table></div></div>
  <div className="panel"><h2>Most active addresses</h2><Bars rows={top}/><h2 style={{marginTop:22}}>Most contacted hosts</h2><Bars rows={hosts} col="var(--signal)"/></div></div></>}

const TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact']
export function Mitre(){
  const [M,setM]=useState(D.mitre),[apiState,setApiState]=useState('loading'),[all,setAll]=useState(false)
  useEffect(()=>{
    let alive=true
    fetch('/api/mitre')
      .then(r=>{if(!r.ok)throw new Error(`HTTP ${r.status}`);return r.json()})
      .then(v=>{if(alive){setM(v);setApiState('connected')}})
      .catch(()=>{if(alive)setApiState('fallback')})
    return ()=>{alive=false}
  },[])
  const groups=Array.isArray(M?.groups)?M.groups:[]
  const g=[...groups].sort((a,b)=>(b[2]||0)-(a[2]||0))
  const total=Number(M?.total)||0, t1595=Number(M?.t1595)||0
  const candidateCount=t1595>0?1:0
  const confirmedCount=0 // Current mapping policy does not confirm a technique from IOC/scanning evidence alone.
  const pct=total>0?(t1595/total*100):0
  const mx=Math.max(1,...g.map(x=>Number(x[3])||0))
  return <><Head t="MITRE ATT&CK" p="Techniques are only named when the evidence shows the behaviour. A listed address alone doesn’t."/>
  {apiState==='fallback'&&<p className="note">API unavailable — showing the bundled snapshot. Start the GAK API to load the latest generated MITRE mapping.</p>}
  {apiState==='loading'&&<p className="note">Loading MITRE mapping from the GAK API…</p>}
  <div className="band"><Stat v={fmt(confirmedCount)} l="confirmed techniques" n="none confirmed under current mapping policy"/><Stat v={fmt(candidateCount)} l="candidate technique" n={candidateCount?'T1595 · Active Scanning':'No candidate technique'} hot/><Stat v={fmt(Number(M.groups_n)||g.length)} l="scanning groups" n="source-to-target groups"/><Stat v={fmt(t1595)} l="alerts associated with T1595" n={`${pct.toFixed(1)}% of ${fmt(total)} Wazuh alerts`}/></div>
  <div className="matrix" role="list">{TACTICS.map((t,i)=><div role="listitem" key={t} className={'tac'+(i===0&&candidateCount?' on':'')}><span>{t}</span>{i===0&&candidateCount?<b>T1595<small>candidate only</small></b>:<em>no mapped evidence</em>}</div>)}</div>
  <p className="note">Enterprise tactics in kill-chain order. {candidateCount?'Reconnaissance has one candidate technique, not a confirmed technique.':'No candidate technique is currently present.'} {M.policy||'A technique requires behavioural evidence; IOC matches alone are insufficient.'}</p>
  <h2 className="sec">Scanning candidates</h2><p className="pp">Each row is one source-to-target pair identified by the mapping output. These are candidate scanning patterns, not proof of attacker intent.</p>
  <div className="tw"><table><thead><tr><th>Source</th><th>Target</th><th>Alerts</th><th>Distinct ports</th><th>Tactic</th><th>Status</th></tr></thead><tbody>{(all?g:g.slice(0,12)).map((x,i)=><tr key={x[0]+x[1]+i} className="static"><td className="mono">{x[0]}</td><td className="mono">{x[1]}</td><td>{fmt(x[2])}</td><td><span className="mini"><i style={{width:(Number(x[3])||0)/mx*100+'%'}}/></span>{fmt(x[3])}</td><td>Reconnaissance</td><td><span className="tag">candidate only</span></td></tr>)}</tbody></table></div>
  <div className="pager"><span>Showing {all?g.length:Math.min(12,g.length)} of {g.length}</span><button className="btn ghost" onClick={()=>setAll(!all)}>{all?'Show fewer':'Show all '+g.length}</button></div>
  <MitreMapping/></>}

export function Wazuh(){
  const W=D.wazuh,Flow=['Zeek logs','Detection JSON','JSONL adapter','Wazuh archives','JSON decoder','Rules','Alerts']
  return <><Head t="Wazuh" p="Wazuh alert and validation evidence from exported files. This page does not query a live Wazuh manager."/>
  <div className="band"><Stat v={fmt(W.alerts)} l="alerts, final run" n="all from rule 100500, level 3" hot/><Stat v={fmt(D.cov.detection_events)} l="detection events" n="from the matching engine"/><Stat v={W.val?.length||0} l="offline validation cases" n="exported evidence snapshot; not a live manager query"/><Stat v={W.rules.length-1} l="threat-intel rules" n="IDs 100500 to 100507"/></div>
  <div className="flow">{Flow.map((s,i)=><span key={s}>{s}{i<Flow.length-1&&<i>›</i>}</span>)}</div>
  <div className="two"><div className="panel"><h2>Validation events <span className="tag syn">exported evidence</span></h2><div className="tw flat"><table><thead><tr><th>Indicator</th><th>Score</th><th>Archived</th><th>Alerted</th><th>Rule</th></tr></thead><tbody>{W.val.map(v=><tr key={v[0]} className="static"><td className="mono">{v[1]}</td><td>{v[2]} <Pill l={lvl(v[2])}/></td><td>{v[4]}</td><td>{v[5]}</td><td className="mono">{v[6]}</td></tr>)}</tbody></table></div>
  <p className="note">Synthetic traffic, used only to prove the rules fire. It’s never mixed with real detections.</p></div>
  <div className="panel"><h2>Rules</h2><div className="rules">{W.rules.filter(r=>r[0]!=='100001').map(r=><div key={r[0]}><b className="mono">{r[0]}</b><span>{r[2].replace('Threat Intelligence: ','').replace(/ - \$\(\w+\)/,'')}</span><em className={'lv l'+r[1]}>L{r[1]}</em></div>)}</div>
  <p className="note">In the real run every alert used the base rule 100500. The specific rules fired in validation.</p></div></div>
  <div className="panel" style={{marginTop:16}}><h2>Environment</h2><div className="env"><span>Wazuh manager 4.14.10</span><span>Ubuntu Server 24.04.3 LTS</span><span>VMware, 3 GB RAM, 2 vCPU</span><span>JSON decoder, JSONL input</span><span>Indexer and dashboard not installed</span></div></div>
  <WazuhWorkspace/></>}

export function Report(){
  const c=D.cov,med=EV.filter(e=>e.r>=25).length,sf=EV.filter(e=>e.st==='SF').length,t=cnt(EV,e=>e.st),p=cnt(EV,e=>e.dp).slice(0,5).map(x=>x[0]).join(', ')
  return <><div className="rhead"><Head t="Investigation report" p={`${c.dataset} · ${ts(0)} to ${ts(SPAN)}`}/><button className="btn" onClick={()=>print()}>Save as PDF</button></div>
  <article className="doc"><h2>Summary</h2><p>{fmt(c.original_ioc_records)} indicators were matched against {fmt(c.log_records.conn)} connections, {fmt(c.log_records.dns)} DNS queries, {fmt(c.log_records.http)} HTTP requests and {fmt(c.log_records.files)} files. The engine produced <b>{fmt(c.detection_events)} detections</b> involving <b>{c.unique_matched_iocs} listed addresses</b>, all exact IP matches in conn.log.</p>
  <h2>Findings</h2><ul><li>{fmt(EV.length-med)} detections scored Low and {fmt(med)} scored Medium. None reached High or Critical.</li>
  <li>{t[0][1]>EV.length/2?'Most':'Many'} connections ended as {STATE[t[0][0]]||t[0][0]} ({fmt(t[0][1])}). Only {fmt(sf)} completed, so most contact looks like scanning that was turned away.</li>
  <li>The most targeted ports were {p}.</li>
  <li>{D.mitre.groups_n} source and target pairs show multi-port behaviour, linked to T1595 Active Scanning as a candidate only. No technique is confirmed.</li>
  <li>Wazuh raised {fmt(D.wazuh.alerts)} alerts for the final run, and 5 of 5 synthetic validation events alerted as expected.</li></ul>
  <h2>Limits</h2><p>An IOC match shows that a listed address appeared in the logs. It doesn’t show that a host was compromised or that a payload ran. {fmt(c.coverage.unsupported)} indicators can’t be matched with the log types available, mainly file hashes without hash evidence.</p>
  <h2>Suggested next steps</h2><ol><li>Review the {fmt(sf)} completed connections first, starting with the Medium priority ones.</li><li>Check firewall logs for the {D.mitre.groups_n} scanning pairs to see whether any were allowed through.</li><li>Collect hash evidence in files.log so the unsupported indicators can be checked.</li></ol></article></>}
