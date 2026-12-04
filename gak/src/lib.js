import D from './data.json'
export {D}
export const fmt=n=>Number(n).toLocaleString('en-US')
export const lvl=s=>s>=75?'Critical':s>=50?'High':s>=25?'Medium':'Low'
export const ts=s=>new Date((D.t0+s)*1000).toISOString().replace('T',' ').slice(0,16)+' UTC'
export const STATE={REJ:'Rejected',RSTO:'Reset by sender',SF:'Completed',S0:'No reply',OTH:'Partial',S1:'Open, not closed',RSTRH:'Reset by responder',RSTR:'Reset by responder'}
export const EV=D.ev.map((e,i)=>({i,t:e[0],src:D.ips[e[1]],dst:D.ips[e[2]],sp:e[3],dp:e[4],st:D.states[e[5]],r:e[7],ioc:D.ips[e[8]],ob:e[9],rb:e[10],l:lvl(e[7])})).sort((a,b)=>a.t-b.t).map(e=>({...e,peer:e.ioc===e.src?e.dst:e.src}))
export const SPAN=EV[EV.length-1].t
export const IOC=Object.fromEntries(D.iocs.map(o=>[o.ioc,o]))
export const cnt=(a,f)=>{const m={};a.forEach(x=>{const k=f(x);m[k]=(m[k]||0)+1});return Object.entries(m).sort((a,b)=>b[1]-a[1])}
