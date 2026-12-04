import {useEffect,useMemo,useRef,useState} from 'react'
import {EV,SPAN,ts,fmt} from './lib.js'
export default function Replay(){
  const cv=useRef(),[c,setC]=useState(.18)
  const [play,setPlay]=useState(()=>!matchMedia('(prefers-reduced-motion: reduce)').matches)
  const g=useMemo(()=>{const a=[...new Set(EV.map(e=>e.ioc))].sort(),b=[...new Set(EV.map(e=>e.peer))].sort()
    return {a:Object.fromEntries(a.map((x,i)=>[x,(i+.5)/a.length])),b:Object.fromEntries(b.map((x,i)=>[x,(i+.5)/b.length])),na:a.length,nb:b.length}},[])
  useEffect(()=>{if(!play)return;let id,last=performance.now()
    const f=n=>{setC(v=>(v+(n-last)/22000)%1);last=n;id=requestAnimationFrame(f)};id=requestAnimationFrame(f);return()=>cancelAnimationFrame(id)},[play])
  useEffect(()=>{const el=cv.current,r=devicePixelRatio||1,w=el.clientWidth,h=el.clientHeight
    if(el.width!==w*r){el.width=w*r;el.height=h*r}
    const x=el.getContext('2d');x.setTransform(r,0,0,r,0,0);x.clearRect(0,0,w,h)
    const L=70,R=w-70,y=(k,n)=>18+k*(h-36)
    x.fillStyle='rgba(180,220,210,.28)'
    for(const k in g.a){x.fillRect(L-3,y(g.a[k]),3,1.4)}
    for(const k in g.b){x.beginPath();x.arc(R+4,y(g.b[k]),1.6,0,7);x.fill()}
    const hi=c*SPAN,W=SPAN/22,lo=hi-W
    for(const e of EV){if(e.t<lo||e.t>hi)continue
      const p=(e.t-lo)/W,y1=y(g.a[e.ioc]),y2=y(g.b[e.peer]),on=e.st==='SF'||e.st==='S1'
      x.strokeStyle=on?`rgba(255,90,44,${.25+.6*p})`:`rgba(120,220,200,${.05+.2*p})`;x.lineWidth=on?1.4:.7
      x.beginPath();x.moveTo(L,y1);x.bezierCurveTo(L+(R-L)*.5,y1,L+(R-L)*.5,y2,R,y2);x.stroke()
      if(p>.9){x.fillStyle=on?'#FF5A2C':'#8CE6D3';x.beginPath();x.arc(R,y2,on?3.2:2,0,7);x.fill()}}
  },[c,g])
  return <div className="replay"><div className="rp-top"><span>Listed addresses ({g.na})</span><span>{ts(c*SPAN)}</span><span>Your hosts ({g.nb})</span></div>
    <canvas ref={cv} aria-label="Replay of matched connections over time"/>
    <div className="rp-bar"><button onClick={()=>setPlay(!play)}>{play?'Pause':'Play'}</button>
      <input type="range" min="0" max="1000" value={c*1000} onChange={e=>{setPlay(false);setC(e.target.value/1000)}} aria-label="Timeline"/>
      <span><i className="d on"/>Traffic completed <i className="d"/>Rejected or unanswered</span></div></div>}
