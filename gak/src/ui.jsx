import {fmt} from './lib.js'
export const Pill=({l})=><span className={'pill '+l}>{l}</span>
export const Bars=({rows,fmtK=k=>k,col})=>{const m=Math.max(...rows.map(r=>r[1]));return <div className="bars">{rows.map(([k,v])=><div className="bar" key={k}><span title={k}>{fmtK(k)}</span><i><b style={{width:Math.max(2,v/m*100)+'%',background:col}}/></i><em>{fmt(v)}</em></div>)}</div>}
export const Stat=({v,l,n,hot})=><div className={'stat'+(hot?' hot':'')}><strong>{v}</strong><span>{l}</span>{n&&<small>{n}</small>}</div>
