function itemHeight(p,d,width){
  const [title,fact,risk,steps]=checks[p.s.items[d.id].code];
  const a=width-(p.small?40:64);
  const lines=(txt,w=a)=>p.lines(txt,w,14,500).length;
  const titleLines=p.lines(title,a,p.small?18:24,800).length;
  return 446+22*(lines(fact,a-32)+lines(risk)+lines(steps))+
    (titleLines-1)*(p.small?22:28)+(p.small&&!d.ticket&&!p.s.items[d.id].done?56:0)+(d.ticket?28:0);
}
function finding(p,d,width,height) {
  const {s,c,small}=p, item=s.items[d.id], pad=small?20:32;
  const [title,fact,risk,steps]=checks[item.code], inner=width-2*pad;
  const status=item.done?'okay':item.critical?'critical':'warning';
  p.logo(item.org,pad+18,38,36);
  const walk=d.order?.length>1&&!d.ticket&&width>=346;
  p.text(customers[item.org],pad+48,38,small?14:15,800,c.ink,'left',width-pad-48-(walk?(small?132:196):62));
  if(walk) {
    const index=d.order.indexOf(d.id);
    const left=width-(small?113:168);
    if(index>0)p.tool('prev','Forrige avvik','back',left,38,32);
    if(!small)p.text((index+1)+' / '+d.order.length,left+42,38,13,600,c.sub,'center');
    if(index+1<d.order.length)p.tool('next','Neste avvik','arrow',width-(small?76:84),38,32);
  }
  const tag=p.status(statusText(item),pad,87,status);
  p.text(item.code,pad+tag+12,87,12,500,c.sub,'left',inner-tag-12,true);
  if(!small)p.text((item.done?'Løst for ':'Åpent i ')+item.age+(item.done?' siden':''),width-pad,87,13,600,c.sub,'right');
  const headline=small?18:24;
  const titleEnd=p.paragraph(title,pad,129,inner,headline,c.ink,800,headline+4);
  const ay=titleEnd+4;
  const factsHeight=p.lines(fact,inner-32,14,500).length*22+60;
  p.rect(pad,ay,inner,factsHeight,12,c.well);
  p.icon(isCloud(item)?'cloud':'pc',pad+24,ay+23,18,c.primary);
  p.text(item.subject,pad+42,ay+23,small?12:14,700,c.ink,'left',inner-52);
  p.paragraph(fact,pad+16,ay+50,inner-32,14,c.sub);
  let ly=ay+factsHeight+28;
  p.text(item.done?'Risiko ved åpning':'Risiko',pad,ly,15,800);
  ly=p.paragraph(risk,pad,ly+26,inner)+18;
  p.text(item.done?'Tidligere anbefaling':'Anbefalt tiltak',pad,ly,15,800);
  ly=p.paragraph(steps,pad,ly+26,inner)+16;
  if(item.done){
    p.status('Verifisert ved ny innsamling',pad,ly,'okay');
  }else if(d.ticket){
    p.text('Demosak for '+scope(item).toLowerCase(),pad,ly,14,800);
    p.text('Ingen data sendes til Atera.',pad,ly+24,13,600,c.sub);
  }else{
    const source=isCloud(item)?'Microsoft 365':'Windows-agent';
    p.text(source+'  ·  '+(item.ticket?'Atera #'+item.ticket:'Uten sak i Atera'),pad,ly,13,600,c.sub,'left',inner);
  }
  const cy=height-(small?70:76);
  if(item.done){
    p.button('close','Tilbake',pad,cy,inner,44,'soft','back');
  }else if(d.ticket){
    p.button('cancelTicket','Avbryt',pad,cy,small?70:124,44);
    const split=small?82:136;
    p.button('createTicket','Lag demosak',pad+split,cy,inner-split,44,'primary');
  }else{
    if(item.ticket) {
      p.text('Demosak #'+item.ticket,pad+4,small?cy-30:cy+22,14,700,c.primary);
    }else p.button('ticket','Lag sak i Atera',pad,small?cy-56:cy,small?inner:172,44,'soft','ticket');
    const extra=small?0:188;
    p.button('verify','Be om ny innsamling',pad+extra,cy,inner-extra,44,'primary','renew');
  }
  p.reading.push([customers[item.org],item.code,statusText(item),item.subject,fact,'Risiko',risk,'Anbefalt tiltak',steps,
    item.done?'Verifisert ved ny innsamling':item.ticket?'Demosak '+item.ticket:'Uten sak i Atera'].join('. '));
}
function collection(p,d,width,height) {
  const {g,c,s,t,small}=p;
  const cx=width/2, cy=112, r=54;
  const finished=d.step==='result', changed=d.outcome==='resolved'||d.outcome==='fresh';
  const f=finished?1:clamp((t-d.start)/3150);
  const accent=finished?changed?c.teal:c.amber:c.blue;
  const stage=finished?(p.animate?ease((t-d.end)/400):1):0;
  const ring=(radius,color,extent)=>{
    g.beginPath();g.arc(cx,cy,radius,-TAU*.25,(extent-.25)*TAU);g.strokeStyle=color;g.lineWidth=6;g.stroke();
  };
  if(finished&&p.animate) {
    const wave=clamp((t-d.end)/840);
    p.dot(cx,cy,70+wave*26,'#00000000',accent+Math.floor(120*(1-wave)).toString(16).padStart(2,'0'),2);
  }
  p.dot(cx,cy,70,finished?(changed?c.tintGreen:c.tintOrange):c.tint);
  ring(r,c.edge,1);ring(r,accent,p.animate?f:finished?1:0);
  if(finished){
    g.save();g.translate(cx,cy);g.scale(.72+.28*stage,.72+.28*stage);
    p.icon(changed?'check':'warning',0,0,48,changed?c.green:c.orange,2.4);g.restore();
  }else p.text(Math.floor(f*100)+' %',cx,cy,22,800,c.ink,'center');
  const item=s.items[d.id], org=d.org??item.org;
  const title=finished?({fresh:'Ferske data',resolved:'Verifisert løst',open:'Avviket er fortsatt åpent'})[d.outcome]:
    f<.22?'Kobler til':f<.78?'Samler inn data':'Vurderer resultatet';
  const source=d.org!==undefined?(d.org===3?'Microsoft 365':'Windows-agent'):isCloud(item)?'Microsoft 365':'Windows-agent';
  const subtitle=customers[org]+'  ·  '+source;
  const zoom=p.animate?smooth(((finished?t-d.end:t-d.start)-10)/290):1;
  p.layer((1-zoom)*12,zoom,()=>p.text(title,cx,216,small?18:24,800,c.ink,'center',width-24));
  p.text(subtitle,cx,250,small?12:14,600,c.sub,'center',width-28);
  const outcome=finished?({fresh:'Alle datakildene har svart.',resolved:'Ny kontroll bekrefter endringen.',open:'Samme avvik ble funnet på nytt.'})[d.outcome]:'Simulert innsamling';
  p.text(outcome,cx,282,small?13:14,600,finished?changed?c.green:c.orange:c.sub,'center',width-24);
  p.button('close',finished?'Ferdig':'Avbryt demo',24,height-68,width-48,44,finished?'primary':'soft');
  p.reading.push([title,subtitle,outcome].join('. '));
}
function reportPage(p,d,width,height) {
  const {s,c,small}=p;
  const m=report(d.org,d.month),pad=small?20:32, inner=width-pad*2;
  p.text(d.month?'Månedsrapport':'Ukerapport',pad,38,14,700,c.primary);
  p.text(customers[d.org],pad,83,small?21:28,800,c.ink,'left',inner);
  p.text(m.dates,pad,119,14,600,c.sub);
  p.line(pad,150,width-pad,150,c.edge);
  p.text('Endringer i perioden',pad,184,17,800);
  const stats=[['Åpnet',m.opened,c.blue],['Verifisert løst',m.resolved,c.teal]];
  stats.forEach(([label,num,color],i)=>{
    const base=213+i*66;
    p.text(label,pad,base,14,600,c.sub);
    p.text(num,width-pad,base,16,800,c.ink,'right');
    p.rect(pad,base+20,inner,8,4,c.well);
    p.rect(pad,base+20,inner*num/Math.max(m.opened,m.resolved)*ease((p.animate?p.t-d.at-150-i*100:999)/680),8,4,color);
  });
  p.text('Ved periodens slutt',pad,352,17,800);
  p.text(m.critical+' kritiske avvik  ·  '+m.warning+' advarsler',pad,388,14,600,c.sub,'left',inner);
  const desc=m.incomplete?'Med forbehold. Data manglet fra én kilde ved periodens slutt.':'Alle tilkoblede kilder hadde ferske data ved periodens slutt.';
  p.paragraph(desc,pad,428,inner,14,c.sub);
  p.button('close','Tilbake',pad,height-72,inner,44,'soft','back');
  p.reading.push([customers[d.org],m.dates,m.opened+' åpnet',m.resolved+' løst',m.critical+' kritiske',m.warning+' advarsler',desc].join('. '));
}
function results(s) {
  const term=s.query.trim().toLocaleLowerCase('nb');
  const all=[...pages.map((title,i)=>({key:'page:'+i,title,sub:'Side',icon:navIcons[i]})),
    ...customers.map((title,i)=>({key:'org:'+i,title,sub:'Kunde',icon:'building'})),
    ...s.items.map(item=>({key:'item:'+item.id,title:item.title,sub:customers[item.org]+' · '+item.code+' · '+item.subject,icon:item.done?'okay':item.critical?'critical':'warning'}))];
  return all.filter(v=>(v.title+' '+v.sub).toLocaleLowerCase('nb').includes(term)).slice(0,6);
}
function search(p,d,width) {
  const {c,s}=p;
  p.icon('search',32,39,20,c.sub);
  p.line(20,76,width-20,76,c.edge);
  const rows=results(s);
  if(!rows.length)p.text('Ingen treff',24,110,14,600,c.sub);
  rows.forEach((r,i)=>{
    const cy=114+i*56;
    const on=p.target(r.key,r.title+' · '+r.sub,12,cy-26,width-24,52);
    if(on||s.match===i)p.rect(12,cy-26,width-24,52,10,c.tint);
    p.icon(r.icon,34,cy,19,c.primary);
    p.text(r.title,56,cy-10,14,700,c.ink,'left',width-80);
    p.text(r.sub,56,cy+11,12,500,c.sub,'left',width-80);
  });
}
function profile(p,d,width) {
  const {s,c}=p;
  p.text('Vardahei IT',24,40,22,800);
  p.text('Tekniker  ·  Demokonto',24,76,14,600,c.sub);
  p.paragraph('Alle data er fiktive. Ingen handlinger sendes til eksterne tjenester.',24,115,width-48,14,c.sub);
  p.button('theme',s.dark?'Bruk lyst tema':'Bruk mørkt tema',24,188,width-48,44,'soft',s.dark?'sun':'moon');
  if(s.systemReduced)p.paragraph('Mindre bevegelse er valgt i systemet.',24,261,width-48,13,c.sub);
  else p.button('motion',s.reduced?'Slå på bevegelse':'Pause bevegelse',24,244,width-48,44,'soft',s.reduced?'play':'pause');
  p.button('reset','Nullstill demodata',24,300,width-48,44,'soft','renew');
  p.reading.push('Vardahei IT. Demokonto. Alle data er fiktive.');
}

function drawDialog(p,d) {
  const {s,g,w,h,c,small,t}=p;
  const kind=d.step||d.type;
  const maxW=w-(small?24:48);
  const changing=kind==='progress'&&d.type==='item'&&p.animate;
  const morph=changing?ease((t-d.start)/520):1;
  const detailWidth=Math.min(maxW,596);
  const targetWidth=Math.min(maxW,{item:596,profile:400,search:564,report:560}[kind]||456);
  const width=mix(detailWidth,targetWidth,morph);
  const newHeight=kind==='item'?itemHeight(p,d,width):({report:560,profile:368,search:468}[kind]||380);
  const height=mix(d.previousHeight||newHeight,newHeight,morph);
  const limit=Math.max(200,h-(small?24:64)), outer=Math.min(height,limit);
  const x=(w-width)/2, y=small&&kind!=='search'?h-outer-12:kind==='search'?Math.max(12,Math.min(h*.14,(h-outer)/2)):(h-outer)/2;
  const enter=p.animate?ease((t-d.at)/440):1;
  const exit=d.closing&&p.animate?smooth((t-d.closing)/260):0;
  const k=enter*(1-exit);
  const anchor=d.anchor||{x:w/2,y:h/2};
  const dx=clamp(anchor.x-w/2,-360,360)*(1-k),dy=(small?outer+24:clamp(anchor.y-h/2,-360,360))*(1-k);
  const size=small?1:.84+.16*k;
  const opts={item:finding,report:reportPage,progress:collection,result:collection,search,profile};
  p.targets=[];p.reading=[];
  p.modal={x,y,w:width,h:outer,max:height-outer,title:kind==='item'?s.items[d.id].title:
    {profile:'Demokonto',search:'Søk',report:'Rapport',progress:'Innsamling',result:'Resultat'}[kind]};
  s.offset=clamp(s.offset,0,height-outer);
  g.save();g.globalAlpha=k;p.rect(0,0,w,h,0,c.mask);
  g.translate(x+width/2+dx,y+outer/2+dy);g.scale(size,size);g.translate(-width/2,-outer/2);
  g.shadowBlur=52;g.shadowColor='#04193833';g.shadowOffsetY=20;
  p.rect(0,0,width,outer,20,c.panel);g.shadowBlur=0;g.shadowColor='transparent';g.shadowOffsetY=0;
  box(g,0,0,width,outer,20);g.clip();
  const start=p.targets.length;
  if(morph<.65) {
    const details=itemHeight(p,d,detailWidth);
    p.layer(-(d.previousOffset||0)-48*morph,1-morph/.65,()=>finding(p,d,detailWidth,details));
    p.targets=[];p.reading=[];
  }
  const slide=p.animate&&kind==='item'&&d.slideAt?ease((t-d.slideAt)/320):1;
  g.save();g.translate((d.slideDir||0)*(1-slide)*56,0);
  p.layer(-s.offset+(1-morph)*32,clamp((morph-.65)/.35)*slide,()=>opts[kind](p,d,width,height));g.restore();
  if(height>outer) {
    const bar=outer*(outer/height);
    p.rect(width-6,4+(outer-bar-8)*s.offset/(height-outer),3,bar,1.5,c.faint);
    if(s.offset>14)p.dot(width-36,38,20,c.well);
  }
  p.tool('dismiss','Lukk','cross',width-34,38,36);
  for(const target of p.targets.slice(start)){
    target.x+=x;target.y+=y;
  }
  if(kind==='search') p.input={x:x+52,y:y+17-s.offset,w:width-112,h:44,alpha:k};
  if(s.playing) {
    const lx=width/2-40;
    p.rect(lx,8,80,3,1.5,c.edge);p.rect(lx,8,80*s.playProgress,3,1.5,c.blue);
  }
  g.restore();
}
