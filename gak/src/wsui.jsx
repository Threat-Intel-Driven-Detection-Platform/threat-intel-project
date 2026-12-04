import {Fragment,createContext,useContext,useEffect,useState} from 'react'
import {fmt} from './lib.js'

// ---- shared state: selected dataset + reload counter (replaces Streamlit's sidebar selectbox / Reload button)
export const WS=createContext({ds:'ganna',rk:0})
export const useWS=()=>useContext(WS)

export const TEAL='#25D9B7',CYAN='#45B9E8',VIOLET='#A78BFA',AMBER='#F2D35E',MUTE='#91A3B5'
export const RISK_ORDER=['Critical','High','Medium','Low']
export const RISK_COLORS={Critical:'#FF5364',High:'#FF9D4D',Medium:'#F2D35E',Low:'#25D9B7'}
export const SERIES=[TEAL,CYAN,'#FF9D4D',VIOLET,'#F2D35E','#FF5364']
export const STATUS_STYLE={confirmed:['Confirmed',TEAL],candidate_only:['Candidate',CYAN],candidate:['Candidate',CYAN],not_confirmed:['Not confirmed',VIOLET],not_reviewed:['Not reviewed',MUTE]}
const LABELS={src_ip:'Source IP',dst_ip:'Destination IP',uid:'Zeek UID',ioc_first_seen:'IOC First Seen',orig_bytes:'Originator Bytes',resp_bytes:'Responder Bytes',conn_state:'Connection State',ioc_value:'IOC Value',ioc_type:'IOC Type',match_id:'Match ID',indicator_type:'Indicator Type',evidence_source:'Evidence Source',matched_field:'Matched Field',risk_score:'Risk Score',risk_level:'Risk Level',threat_type:'Threat Type',match_type:'Match Type',rule_id:'Rule ID',alert_level:'Alert Level',mitre_review:'MITRE Review',mitre_reason:'MITRE Reason',confirmed_mitre:'Confirmed MITRE IDs'}
export const label=k=>LABELS[k]||String(k).replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase())
const MONO=new Set(['match_id','indicator','ioc_value','src_ip','dst_ip','uid','domain','port','matched_field','id','rule_id','technique_id'])
export const miss=v=>v==null||v===''||(Array.isArray(v)&&!v.length)||(typeof v==='string'&&['null','none','nan','n/a'].includes(v.trim().toLowerCase()))
export const arr=v=>Array.isArray(v)?v:[]
export const isObj=v=>v&&typeof v==='object'&&!Array.isArray(v)
export function fv(k,v){
  if(Array.isArray(v))return v.join(', ')
  if(typeof v==='boolean')return v?'Yes':'No'
  if(isObj(v))return JSON.stringify(v)
  if(typeof v==='number')return Number.isInteger(v)?(k==='orig_bytes'||k==='resp_bytes'?fmt(v):String(v)):v.toFixed(2)
  return String(v)
}
const cell=(v,k)=>miss(v)?'—':fv(k,v)

// ---- data hook: same /api, same "never silently fail" rule as the Python app
export function useApi(url){
  const {rk}=useWS(),[s,set]=useState({data:null,err:'',loading:true})
  useEffect(()=>{let alive=true;set(x=>({...x,loading:true,err:''}))
    fetch(url).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json()})
      .then(d=>alive&&set({data:d,err:'',loading:false})).catch(e=>alive&&set({data:null,err:e.message,loading:false}))
    return()=>{alive=false}},[url,rk])
  return s}
export function Gate({s,children}){
  if(s.err)return <Notice kind="danger"><b>GAK API unavailable.</b> Start it with <code>npm run api</code> and check <code>THREAT_INTEL_PROJECT</code>. ({s.err})</Notice>
  if(!s.data)return <p className="note">Loading…</p>
  return children(s.data)}

// ---- small building blocks
export const Notice=({kind='info',children})=><div className={'notice '+kind}>{children}</div>
export const Badge=({c=CYAN,children})=><span className="badge" style={{'--c':c}}>{children}</span>
export const RiskBadge=({l})=>l?<Badge c={RISK_COLORS[l]||MUTE}>{l}</Badge>:null
export const StatusBadge=({s})=>{const [t,c]=STATUS_STYLE[s]||[String(s).replace(/_/g,' '),MUTE];return <Badge c={c}>{t}</Badge>}
export const Kpis=({items})=><div className="kpis">{items.map(([l,v,n,c])=><div className="kpi" key={l} style={{'--c':c||TEAL}}><span>{l}</span><b>{v}</b>{n&&<small>{n}</small>}</div>)}</div>
export const Card=({t,s,children})=><div className="panel"><h2>{t}</h2>{s&&<p className="note" style={{margin:'-6px 0 12px'}}>{s}</p>}{children}</div>
export const Empty=({t,d})=><div className="empty"><b>{t}</b>{d&&<p>{d}</p>}</div>
export const Expander=({title,children})=><details className="xp"><summary>{title}</summary><div className="xpb">{children}</div></details>
export const Code=({children})=><pre className="code">{children}</pre>

export function KVCard({title,rec,keys}){
  const rows=keys.filter(k=>!miss(rec?.[k]))
  return <div className="panel"><h2>{title}</h2>{rows.length?<div className="kvc">{rows.map(k=><Fragment key={k}><div className="k">{label(k)}</div><div className={'v'+(MONO.has(k)?' mono':'')}>{fv(k,rec[k])}</div></Fragment>)}</div>:<p className="note">No data recorded.</p>}</div>}

export const ScoreBar=({score,level})=>{const v=Math.max(0,Math.min(100,+score)),c=RISK_COLORS[level]||TEAL
  return <div className="sc"><div className="sn" style={{color:c}}>{Math.round(v)}<small> /100</small></div><div className="sbar"><div style={{width:v+'%',background:c}}/></div></div>}

const COMP=[['confidence_points','Confidence',30],['threat_type_points','Threat classification',12],['match_type_points','Match type',20],['network_evidence_points','Network evidence',15]]
export function RiskPanel({rec}){
  const score=rec.risk_score!=null&&Number.isFinite(+rec.risk_score)?+rec.risk_score:null,level=miss(rec.risk_level)?'':rec.risk_level
  const d=isObj(rec.risk_score_details)?rec.risk_score_details:{}
  if(score==null&&!Object.keys(d).length)return <Card t="Risk Assessment"><p className="note">Risk scoring is not included in this dataset.</p></Card>
  const comps=COMP.filter(([k])=>d[k]!=null&&!isNaN(+d[k])),reasons=arr(d.reasons)
  return <Card t="Risk Assessment">
    {score!=null&&<><div style={{marginBottom:12}}><RiskBadge l={level}/></div><ScoreBar score={score} level={level}/></>}
    {comps.length>0&&<div className="kvc" style={{marginTop:14}}>{comps.map(([k,n,m])=><Fragment key={k}><div className="k">{n}</div><div className="v"><div className="sc"><span className="mono" style={{minWidth:62}}>{+d[k]} / {m}</span><div className="sbar"><div style={{width:Math.min(100,+d[k]/m*100)+'%',background:CYAN}}/></div></div></div></Fragment>)}</div>}
    {d.raw_score!=null&&d.maximum_raw_score&&<p className="note">Raw score {d.raw_score} of {d.maximum_raw_score}</p>}
    {reasons.length>0&&<><div className="k" style={{marginTop:14}}>Reasons</div><ul className="rl">{reasons.map((r,i)=><li key={i}>{r}</li>)}</ul></>}
    {!miss(d.interpretation)&&<Notice kind="info"><b>Interpretation.</b> {d.interpretation}</Notice>}
  </Card>}

export function Donut({rows,colors,center}){
  const tot=rows.reduce((s,r)=>s+r[1],0)||1,R=52,C=2*Math.PI*R,col=i=>colors?.[i]||SERIES[i%SERIES.length];let off=0
  return <div className="donut-wrap"><svg viewBox="0 0 140 140" width="170" height="170" role="img" aria-label="Distribution chart"><g transform="rotate(-90 70 70)" fill="none" strokeWidth="18">
    {rows.map(([k,v],i)=>{const len=v/tot*C,el=<circle key={k} cx="70" cy="70" r={R} stroke={col(i)} strokeDasharray={`${len} ${C-len}`} strokeDashoffset={-off}/>;off+=len;return el})}</g>
    <text x="70" y="76" textAnchor="middle" fill="#F0F5F9" fontSize="20" fontWeight="800">{center}</text></svg>
    <ul className="legend">{rows.map(([k,v],i)=><li key={k}><i style={{background:col(i)}}/>{k} <b>{fmt(v)}</b></li>)}</ul></div>}

export function VBars({rows,colors}){
  const m=Math.max(1,...rows.map(r=>r[1]))
  return <div className="vbars">{rows.map(([k,v],i)=><div key={k} className="vb"><em>{fmt(v)}</em><div className="vbc"><i style={{height:Math.max(1,v/m*100)+'%',background:colors?.[i]||TEAL}}/></div><span title={k}>{k}</span></div>)}</div>}

export function ChipFilter({label:l,options,value,onChange}){
  const on=o=>!value||value.has(o),tog=o=>{const s=new Set(value||options);s.has(o)?s.delete(o):s.add(o);onChange(s.size===options.length?null:s)}
  return <div className="cf"><b>{l}</b>{options.map(o=><button key={o} className={on(o)?'on':''} onClick={()=>tog(o)}>{o||'(none)'}</button>)}</div>}

// cols: [key,label,render?,mono?]
export function PagedTable({cols,rows,onPick,picked,size=20}){
  const [p,setP]=useState(0),n=Math.max(1,Math.ceil(rows.length/size)),pg=Math.min(p,n-1)
  return <><div className="tw"><table><thead><tr>{cols.map(c=><th key={c[0]}>{c[1]}</th>)}</tr></thead>
    <tbody>{rows.slice(pg*size,pg*size+size).map((r,i)=>{const ix=pg*size+i
      return <tr key={ix} className={picked===ix?'picked':onPick?'':'static'} onClick={()=>onPick&&onPick(ix)} tabIndex={onPick?0:undefined} onKeyDown={e=>onPick&&e.key==='Enter'&&onPick(ix)}>
        {cols.map(c=><td key={c[0]} className={c[3]?'mono':''}>{c[2]?c[2](r):cell(r[c[0]],c[0])}</td>)}</tr>})}</tbody></table></div>
    {rows.length>size&&<div className="pager"><button className="btn ghost" disabled={pg===0} onClick={()=>setP(pg-1)}>Previous</button><span>Page {pg+1} of {n} · {fmt(rows.length)} rows</span><button className="btn ghost" disabled={pg>=n-1} onClick={()=>setP(pg+1)}>Next</button></div>}</>}

// table whose columns come from the data itself (like st.dataframe)
export function AutoTable({rows,size=15}){
  const keys=[...new Set(rows.slice(0,40).flatMap(r=>Object.keys(r)))]
  return <PagedTable size={size} rows={rows} cols={keys.map(k=>[k,label(k)])}/>}
