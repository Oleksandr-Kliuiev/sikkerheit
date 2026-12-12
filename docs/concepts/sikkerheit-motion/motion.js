// All time values are in milliseconds. The same clock drives pointer, keyboard and demo paths.
function initial(t=0) {
  return {...sample(),page:0,fromPage:0,org:null,filter:0,customerFilter:0,sortByName:false,month:false,
    entered:t,changedAt:t,navAt:t,listAt:t,weeksAt:t,weeks:8,lastSegment:0,segmentAt:t,
    playProgress:0,playing:false,tilt:0,offset:0,scroll:0,query:'',match:0,focusKey:null};
}
function countValues(s) {
  return {fresh:customers.length-s.stale.length,values:[1,2,4].map(n=>selectRows(s,n).length)};
}
function reset(s,t) {
  const {dark,reduced,systemReduced}=s;
  for(const key of Object.keys(s)) delete s[key];
  Object.assign(s,initial(t),{dark,reduced,systemReduced});
}
function notice(s,text,t) {
  s.toast={text,at:t};
}
function navigate(s,t,page,filter=0,org=null) {
  const prior=s.before||countValues(s);
  s.previous=s.reduced||s.modal?null:{...s,targets:null,previous:null,pointer:null,playing:false,tooltip:null};
  s.fromPage=s.page;
  s.scroll=0;s.navAt=t;s.page=page;s.org=org;s.entered=t;s.offset=0;
  s.before=prior;s.changedAt=t;s.positions=null;s.listAt=t;
  s.filter=page===1?filter:0;s.customerFilter=page===2?filter:0;
  s.modal=null;s.toast=null;s.pointer=null;s.focusKey=null;s.segment=null;
}
function launch(s,t,payload,rect) {
  const anchor=rect?{x:rect.x+rect.w/2,y:rect.y+rect.h/2}:null;
  s.modal={at:t,anchor,returnTo:rect?.key,...payload};
  s.offset=0;s.toast=null;s.pointer=null;
}
function dismiss(s,t) {
  const d=s.modal;
  if(!d||d.closing)return;
  if(s.reduced)finishClosing(s,t);
  else d.closing=t;
}
function finishClosing(s,t) {
  const d=s.modal;
  s.modal=null;s.offset=0;s.pointer=null;
  s.focusKey=d.returnTo;s.focusAt=t;
  if(d.outcome==='resolved'&&d.order){
    const i=d.order.indexOf(d.id),next=d.order[i+1]??d.order[i-1];
    if(next!==undefined)s.focusKey='item:'+next;
  }
  if(d.message)notice(s,d.message,t);
}
function transitionList(s,t) {
  const list=s.page===0?selectRows(s,1).filter(f=>!f.ticket):
    s.org!==null?selectRows(s,0,s.org):selectRows(s);
  s.positions=Object.fromEntries(list.map((r,i)=>[r.id,i]));
  s.listAt=t;
}
function act(s,key,t,rect) {
  const [action,arg]=key.split(':'), n=Number(arg), d=s.modal;
  if(d?.closing)return;
  s.focusKey=null;
  switch(action) {
    case 'reset': reset(s,t);notice(s,'Demodata er nullstilt',t);break;
    case 'demo': if(s.playing)endDemo(s,t);else startDemo(s,t);break;
    case 'page': navigate(s,t,n);break;
    case 'home': navigate(s,t,0);break;
    case 'queue': navigate(s,t,1,n);break;
    case 'customers': navigate(s,t,2,n);break;
    case 'org': {
      const back={page:s.page,filter:s.customerFilter,scroll:s.scroll,org:s.org};
      navigate(s,t,2,0,n);s.back=back;break;
    }
    case 'back': {
      if(d){dismiss(s,t);break}
      const b=s.back||{page:2,filter:0,scroll:0};
      navigate(s,t,b.page,b.filter,b.org??null);s.scroll=b.scroll;s.back=null;break;
    }
    case 'profile': launch(s,t,{type:'profile'},rect);break;
    case 'motion': if(!s.systemReduced) s.reduced=!s.reduced;break;
    case 'theme':
      s.dark=!s.dark;
      s.themeAt=t;
      s.reveal={x:rect?rect.x+rect.w/2:0,y:rect?rect.y+rect.h/2:0};
      break;
    case 'weeks': s.weeks=s.weeks===8?4:8;s.weeksAt=t;s.pointer=null;break;
    case 'week': s.pointer=key;break;
    case 'filter':
    case 'clientFilter':
    case 'month': {
      const prop=action==='clientFilter'?'customerFilter':action;
      if(s.page===1)transitionList(s,t);
      s.lastSegment=Number(s[prop]);s.segmentAt=t;s.segment=action;s[prop]=n;
      s.scroll=0;break;
    }
    case 'attention':s.attentionAll=!s.attentionAll;s.expandAt=t;break;
    case 'sort':transitionList(s,t);s.sortByName=!s.sortByName;s.scroll=0;break;
    case 'search':s.query='';s.match=0;launch(s,t,{type:'search'},rect);break;
    case 'item': {
      const candidates=s.page===1?selectRows(s):
        s.org!==null?selectRows(s,0,s.org):selectRows(s,1).filter(f=>!f.ticket);
      const order=d?.type==='search'?[n]:candidates.map(f=>f.id);
      launch(s,t,{type:'item',id:n,order:order.includes(n)?order:[n]},rect);
      break;
    }
    case 'next':
    case 'prev': {
      const dir=action==='next'?1:-1;
      const next=d.order[d.order.indexOf(d.id)+dir];
      if(next!==undefined){
        d.id=next;d.returnTo='item:'+next;d.slideAt=t;d.slideDir=dir;
        s.offset=0;s.pointer=null;
      }
      break;
    }
    case 'report':launch(s,t,{type:'report',org:n,month:s.org===null&&s.month},rect);break;
    case 'close':
    case 'dismiss':dismiss(s,t);break;
    case 'ticket':
    case 'cancelTicket':d.ticket=action==='ticket';break;
    case 'createTicket':
      transitionList(s,t);
      s.items[d.id].ticket=800+d.id;
      d.message='Demosak #'+s.items[d.id].ticket+' opprettet · Avviket er åpent';
      dismiss(s,t);break;
    case 'refresh':launch(s,t,{type:'refresh',org:n,step:'progress',start:t},rect);break;
    case 'verify':
      d.previousHeight=s.modalBounds?.h;d.previousOffset=s.offset;
      d.step='progress';d.start=t;s.offset=0;s.pointer=null;break;
  }
}
function completeRun(s,t) {
  const d=s.modal;
  s.before=countValues(s);
  s.changedAt=t;
  transitionList(s,t);
  if(d.type==='refresh') {
    s.stale=s.stale.filter(v=>v!==d.org);
    d.outcome='fresh';
  } else {
    const f=s.items[d.id];
    // Simulated source evidence. A recheck alone never means remediation.
    const fixed=[0,2,5,7,11,15].includes(f.id);
    if(fixed){
      f.done=true;f.age='Nå';f.checked=t;
      d.outcome='resolved';d.message='Verifisert løst · '+customers[f.org];
    }else d.outcome='open';
  }
  d.step='result';d.end=t;
}
const sequence=[
  [2100,'queue:1'],[3700,'item:0'],[6300,'verify'],[11000,'close'],
  [12200,'page:0'],[14600,'org:3'],[16400,'page:3'],[17700,'month:1'],
  [19000,'report:0'],[21300,'close'],[22300,'page:0'],[24300,'theme'],[26700,'finish'],
];
function startDemo(s,t) {
  const restore={...s,pointer:null,toast:null};
  reset(s,t);
  s.playing=true;s.playAt=t;s.restore=restore;s.next=0;
}
function endDemo(s,t) {
  const restore=s.restore;
  if(!restore)return;
  for(const key of Object.keys(s)) delete s[key];
  Object.assign(s,restore,{entered:t,changedAt:t,before:null,navAt:t,fromPage:restore.page});
}
function update(s,t) {
  if(s.previous&&t-s.entered>=345)s.previous=null;
  if(s.modal?.closing&&t-s.modal.closing>=260)finishClosing(s,t);
  if(!s.modal?.closing&&s.modal?.step==='progress'&&t-s.modal.start>=3150)completeRun(s,t);
  if(s.toast&&t-s.toast.at>=3300)s.toast=null;
  if(!s.playing)return;
  const delta=t-s.playAt;
  const [at,key]=sequence[s.next];
  s.playProgress=clamp(delta/sequence.at(-1)[0]);
  const target=s.targets?.find(v=>v.key===key);
  if(s.modalBounds?.max&&target&&delta>at-1300){
    const m=s.modalBounds;
    const targetOffset=clamp(target.y+target.h-m.y+s.offset-m.h+24,0,m.max);
    s.offset=s.reduced?targetOffset:mix(s.offset,targetOffset,.22);
  }
  s.pointer=delta>at-550?key:null;
  if(delta<at)return;
  if(key==='finish'){endDemo(s,t);return}
  act(s,key,t,target);
  s.next++;
}
function demoPointer(p) {
  const {g,s,t}=p;
  if(!s.playing||!p.animate)return;
  const [at,key]=sequence[s.next], dt=t-s.playAt;
  const target=p.targets.find(r=>r.key===key);
  if(!target||at-dt>860||target.y>p.h||target.y<0)return;
  const x=target.x+target.w*.62, y=target.y+target.h*.53;
  const u=clamp((dt-at+860)/860), f=ease(u*1.55);
  g.save();g.globalAlpha=f;
  g.translate(x+58*(1-f),y+45*(1-f));
  if(u>.65) {
    const b=(u-.65)/.35;
    p.dot(0,0,24*b,'#4385ff29','#75b4ff',2-b);
  }
  g.shadowBlur=6;g.shadowColor='#10213866';
  const cursor=new Path2D('M0 0L3 22L9 16L14 25L18 23L13 14L21 13Z');
  g.fillStyle='#132643';g.fill(cursor);g.strokeStyle='#fff';g.lineWidth=2;g.stroke(cursor);g.restore();
}
function scene(p) {
  const {s,g,c,h,w}=p;
  p.rect(0,0,w,h,0,c.page);
  const drawPage=()=>{
    const top=heading(p);
    let end;
    const render=s.org!==null?customerPage:[home,queue,customerList,(p,y)=>customerList(p,y,true)][s.page];
    if(render===home)end=home(p,top);
    else p.enter(30,()=>{end=render(p,top)});
    p.content=end+32+p.bottom;
  };
  p.layer(-p.scroll,1,drawPage);
  if(s.previous&&p.animate&&p.age<345) {
    const prev=s.previous, fade=ease(p.age/345);
    const direction=s.page<prev.page||(s.page===prev.page&&prev.org!==null)?-1:1;
    const outgoing=new Paint(g,prev,w,h,p.t,prev.scroll);
    g.save();
    g.beginPath();g.rect(0,p.header,w,h-p.header-p.bottom);g.clip();
    g.globalAlpha*=1-fade;
    g.translate(-direction*fade*42,0);
    scene(outgoing);
    g.restore();
  }
  p.targets=p.targets.filter(r=>r.y+r.h>p.header&&r.y<p.h-p.bottom);
  const body=p.targets;p.targets=[];
  navigation(p);
  p.headerControls=p.targets.length;
  p.targets.push(...body);
  if(s.modal)drawDialog(p,s.modal);
  else if(s.toast){
    const k=p.animate?ease((p.t-s.toast.at)/340)*ease((3300-p.t+s.toast.at)/300):1;
    const width=Math.min(w-32,p.measure(s.toast.text,13,700)+60);
    const xx=(w-width)/2,yy=h-p.bottom-72;
    p.layer((1-k)*24,k,()=>{
      p.rect(xx,yy,width,48,13,'#162b47');
      p.icon('okay',xx+23,yy+24,19,'#64f2c4',2);
      p.text(s.toast.text,xx+42,yy+24,13,700,'#fff','left',width-52);
    });
  }
  demoPointer(p);
}
function render(g,s,w,h,t) {
  update(s,t);
  const p=new Paint(g,s,w,h,t,s.scroll);
  const f=p.animate?ease((t-(s.themeAt??-2000))/780):1;
  if(f<1){
    const {x,y}=s.reveal;
    const old=new Paint(g,{...s,dark:!s.dark},w,h,t,s.scroll);
    scene(old);
    g.save();g.beginPath();g.arc(x,y,Math.hypot(w,h)*f,0,TAU);g.clip();
  }
  scene(p);
  if(f<1)g.restore();
  s.targets=p.targets;s.modalBounds=p.modal;
  return p;
}
