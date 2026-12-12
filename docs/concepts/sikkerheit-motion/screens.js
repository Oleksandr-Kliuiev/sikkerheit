function navigation(p) {
  const {g,s,c,w,h,small,compact,left:x}=p;
  const cy=p.header/2, end=w-x;
  p.rect(0,0,w,p.header,0,c.panel);
  p.line(0,p.header-.5,w,p.header-.5,c.edge);
  p.target('home','Sikkerheit · Oversikt',x,cy-22,small?146:166,44);
  g.save();g.translate(x,cy-14);g.scale(1.04,1.04);
  for(const [path,fill] of [['M0 25L15 1L19 10L10 25Z',s.dark?'#67c5ff':'#2271e9'],
    ['M13 25L20.5 13L28 25Z',s.dark?'#98aaff':'#132b61'],['M20 3L36 25L31 25Z',s.dark?'#4e9bff':'#508afa']]){
    g.fillStyle=fill;g.fill(new Path2D(path));
  }
  g.restore();p.text('Sikkerheit',x+46,cy-1,small?20:22,800);
  if(small){
    p.rect(0,h-p.bottom,w,p.bottom,0,c.panel);p.line(0,h-p.bottom+.5,w,h-p.bottom+.5,c.edge);
  }
  const navLeft=small?0:x+(compact?172:Math.min(236,w*.17));
  const navWidth=small?w:compact?Math.min(w-348,478):Math.min(592,w*.47);
  const step=navWidth/4;
  const active=(p.animate?mix(s.fromPage,s.page,ease((p.t-s.navAt)/445)):s.page);
  const indicator=small?40:Math.min(step-18,112);
  p.rect(navLeft+step*(active+.5)-indicator/2,small?h-p.bottom:p.header-3,indicator,3,1.5,c.primary);
  pages.forEach((name,i)=>{
    const cx=navLeft+(i+.5)*step, current=s.page===i;
    const on=p.target('page:'+i,name+(i===1?' · '+selectRows(s,0).length+' åpne':''),cx-step/2,small?h-p.bottom:0,step,small?p.bottom:p.header,current);
    const ink=current||on?c.primary:c.sub;
    if(small){
      p.icon(navIcons[i],cx,h-p.bottom+21,21,ink,current?2.2:1.8);
      p.text(i===1&&p.tiny?'Kø':name,cx,h-p.bottom+45,12,current?800:600,ink,'center');
    }else{
      const hasIcon=step>112, count=i===1&&step>130, size=compact?13:14;
      const offset=p.measure(name,size,700)/2+(hasIcon?14:0)+(count?16:0);
      if(hasIcon) p.icon(navIcons[i],cx-offset+10,cy,19,ink,1.9);
      p.text(name,cx+(hasIcon?14:0)-(count?16:0),cy,size,700,ink,'center');
      if(count) {
        p.rect(cx+offset-26,cy-10,26,20,7,current?c.tint:c.well);
        p.text(selectRows(s,0).length,cx+offset-13,cy,12,700,ink,'center');
      }
    }
  });
  const avatar=end-18;
  const hover=p.target('profile','Demokonto og innstillinger',avatar-20,cy-20,40,40);
  p.dot(avatar,cy,18,hover?c.primary:c.tint);
  p.text('VT',avatar,cy,13,800,hover?'#fff':c.primary,'center');
  if(!p.tiny)p.tool('theme',s.dark?'Lyst tema':'Mørkt tema',s.dark?'sun':'moon',avatar-53,cy);
  if(w<1070)p.tool('search','Søk', 'search',avatar-(p.tiny?46:100),cy);
  else {
    const sw=Math.min(200,w*.147), sx=avatar-94-sw;
    const on=p.target('search','Søk · ⌘ K',sx,cy-19,sw,38);
    p.rect(sx,cy-19,sw,38,11,c.well,on?c.primary:null);
    p.icon('search',sx+20,cy,18,c.sub);
    p.text('Søk',sx+37,cy,14,600,c.sub);
    p.rect(sx+sw-46,cy-11,37,22,5,c.panel,c.edge);
    p.icon('command',sx+sw-35,cy,13,c.sub);
    p.text('K',sx+sw-20,cy,12,700,c.sub,'center');
  }
}
function heading(p) {
  const {s,c,small,compact,left:x,width:w}=p;
  const h=small?72:84, cy=p.header+h/2;
  const name=s.org===null?pages[s.page]:customers[s.org];
  if(s.org!==null){
    p.tool('back','Tilbake','back',x+18,cy,36,true);
    p.logo(s.org,x+68,cy,36);
    p.text(name,x+100,cy,small?19:30,800,c.ink,'left',w-100);
    return p.header+h;
  }
  const title=p.text(name,x,cy-1,small?26:32,800);
  if(!small){
    p.line(x+title+23,cy-11,x+title+23,cy+11,c.edge);
    const details=['Fredag 11. desember 2026',selectRows(s,0).length+' åpne avvik',
      customers.length+' kunder  ·  '+sumPCs+' PC-er','Automatisk generert'][s.page];
    p.text(details,x+title+44,cy,14,500,c.sub);
  }
  const on=s.playing, label=on?'Stopp demo':'Spill demo';
  const bx=x+w-(small?114:128);
  if(!compact){
    p.dot(bx-155,cy,3.5,c.teal);
    p.text('Demo  ·  '+now,bx-144,cy,13,600,c.sub);
    p.tool('reset','Start demoen på nytt','renew',bx-32,cy,36);
  }
  p.button('demo',label,bx,cy-19,x+w-bx,38,'soft',on?'stop':'play');
  if(on)p.rect(bx+6,cy+16,(x+w-bx-12)*s.playProgress,3,1.5,c.blue);
  return p.header+h;
}
function metrics(p,y) {
  const {g,c,s,width:w,left:x,small,tiny}=p;
  const gap=small?8:16, cw=(w-gap*2)/3, h=small?104:116;
  const data=[
    ['critical','Kritiske avvik','Kritiske',c.red,c.tintRed,c.coral,[9,7,9,5,8,6,7,6]],
    ['warning','Advarsler','Advarsler',c.orange,c.tintOrange,c.amber,[9,12,11,15,10,13,10,12]],
    ['okay','Verifisert løst','Løst',c.green,c.tintGreen,c.teal,resolvedSeries],
  ];
  data.forEach(([icon,title,short,ink,tint,color,trend],i)=>{
    const n=[1,2,4][i], rows=selectRows(s,n), count=rows.length, xx=x+i*(cw+gap);
    const orgs=new Set(rows.map(f=>f.org)).size;
    const suffix=i===2?'denne uken':'hos '+orgs+(orgs===1?' kunde':' kunder');
    const key='queue:'+n, on=s.pointer===key;
    const hover=on&&p.animate?-3:0;
    p.enter(100+i*70,()=>p.layer(hover,1,()=>{
      p.card(xx,y,cw,h,small?13:16);
      p.target(key,title+' · '+count+' '+suffix,xx,y,cw,h);
      const mx=xx+(small?12:p.compact?16:22);
      if(small){
        p.icon(icon,mx+8,y+21,18,ink,2);
        p.text(short,mx,y+45,12,700,c.sub,'left',cw-16);
        p.number(count,s.before?.values?.[i]??0,mx,y+76,26,800,c.ink,s.changedAt);
        if(!tiny)p.icon('upRight',xx+cw-18,y+75,14,c.faint);
      }else{
        p.rect(mx,y+19,28,28,9,tint);
        p.icon(icon,mx+14,y+33,17,ink,2.2);
        p.text(title,mx+38,y+33,14,700,c.sub);
        p.number(count,s.before?.values?.[i]??0,mx,y+77,36,800,c.ink,s.changedAt);
        if(cw>288)p.text(suffix,mx+10+p.measure(count,36,800),y+82,13,500,c.sub);
        if(cw<290)p.icon('upRight',xx+cw-28,y+76,18,c.faint);
        else {
          const width=Math.min(124,cw*.29), right=xx+cw-23, base=y+86;
          const series=[...trend.slice(0,-1),p.animate?mix(s.before?.values?.[i]??count,count,ease((p.t-s.changedAt)/550)):count];
          const low=Math.min(...series), high=Math.max(...series);
          const pts=series.map((v,j)=>[right-width+j*width/7,base-7-(v-low)/(high-low||1)*34]);
          g.save();g.beginPath();g.rect(right-width-3,y,(width+10)*ease((p.age-i*70-120)/920),h);g.clip();
          curve(g,pts);g.lineWidth=2.25;g.strokeStyle=color;g.stroke();
          g.lineTo(right,base+12);g.lineTo(right-width,base+12);g.closePath();
          const gradient=g.createLinearGradient(0,base-45,0,base+12);
          gradient.addColorStop(0,color+'3f');gradient.addColorStop(1,color+'00');
          g.fillStyle=gradient;g.fill();
          p.dot(...pts[7],on?5.5:4,color,c.panel,2);
          g.restore();
        }
      }
    }));
  });
  return y+h;
}
function weekly(p,x,y,w,h) {
  const {g,s,c,small}=p;
  const pad=small?16:24, cx=x+pad, weeks=s.weeks;
  p.card(x,y,w,h);
  p.text('Utvikling',cx,y+34,18,800);
  const rx=x+w-pad;
  const on=p.target('weeks','Vis '+(weeks===8?4:8)+' uker',rx-88,y+16,88,36);
  p.rect(rx-88,y+16,88,36,9,on?c.well:c.panel,c.edge);
  p.text(weeks+' uker',rx-75,y+34,13,700,c.sub);p.icon('down',rx-16,y+34,14,c.sub);
  const series=[openedSeries,[...resolvedSeries.slice(0,7),selectRows(s,4).length]];
  const px=cx+28, py=y+113, bottom=y+h-48, pw=rx-px-8;
  const steps=Math.ceil(Math.max(...series.flat())/5);
  const max=steps*5;
  for(let i=0;i<=4;i++){
    const yy=mix(bottom,py,i/4);
    p.text(Math.round(max*i/4),cx+14,yy,12,500,c.faint,'right');
    g.setLineDash(i?[3,5]:[]);p.line(px,yy,rx,yy,c.edge);g.setLineDash([]);
  }
  const colors=[c.blue,c.teal];
  const idx=s.pointer?.startsWith('week:')?Number(s.pointer.split(':')[1]):7;
  const prog=p.animate?ease(Math.min(p.age-270,p.t-s.weeksAt)/830):1;
  series.forEach((values,i)=>{
    const lx=cx+(i===0?0:small?106:122);
    p.dot(lx+5,y+75,4.5,colors[i]);
    const label=i===0?'Åpnet':'Verifisert løst';
    const len=p.text(label,lx+17,y+75,13,600,c.sub);
    if(w>300 || weeks===4)p.text(values[idx],lx+25+len,y+75,13,800);
    const pts=values.slice(-weeks).map((v,j)=>[px+j*pw/(weeks-1),bottom-(bottom-py)*v/max]);
    g.save();g.beginPath();g.rect(px-8,py-6,(pw+16)*prog,bottom-py+16);g.clip();
    curve(g,pts);g.lineWidth=2.7;g.strokeStyle=colors[i];g.stroke();
    g.lineTo(px+pw,bottom);g.lineTo(px,bottom);g.closePath();
    const grad=g.createLinearGradient(0,py,0,bottom);
    grad.addColorStop(0,colors[i]+'2e');grad.addColorStop(1,colors[i]+'00');
    g.fillStyle=grad;g.fill();
    p.dot(...pts[clamp(idx-(8-weeks),0,weeks-1)],4.7,colors[i],c.panel,2);
    g.restore();
  });
  for(let j=0;j<weeks;j++){
    const i=j+8-weeks, dx=pw/(weeks-1), xx=px+dx*j;
    const focus=p.target('week:'+i,'Uke '+(i+43)+' · '+series[0][i]+' åpnet · '+series[1][i]+' verifisert løst',
      xx-(j?dx/2:16),py-8,(j===0||j===weeks-1)?dx/2+16:dx,bottom-py+44);
    if(focus) {
      g.setLineDash([3,4]);p.line(xx,py,xx,bottom,c.faint);g.setLineDash([]);
      const tx=clamp(xx-61,cx,rx-122);
      p.rect(tx,py-28,122,28,8,c.ink);
      p.text('U'+(43+i)+'   '+series[0][i]+' / '+series[1][i],tx+61,py-14,12,700,c.panel,'center');
    }
    p.text((j===0&&w>390?'Uke ':'')+(i+43),xx,bottom+24,12,idx===i?800:500,idx===i?c.ink:c.faint,'center');
  }
}
function row(p,item,x,y,w,h,showOrg=true) {
  const {s,c,g}=p, cy=y+h/2, pad=w<460?16:24;
  const stale=item.gap, org=item.org, key=stale?'org:'+org+':gap':'item:'+item.id;
  const severity=stale?'clock':item.done?'okay':item.critical?'critical':'warning';
  const status=stale?'Gamle data':statusText(item);
  const title=stale?(org===3?'Microsoft 365 har gamle data':'En PC har ikke sendt data'):item.title;
  const sub=stale?customers[org]:[showOrg?customers[org]:null,scope(item),item.ticket?'Atera #'+item.ticket:null].filter(Boolean).join('  ·  ');
  const label=title+' · '+sub+' · '+status+' · '+item.age;
  const on=p.target(key,label,x+6,y+2,w-12,h-4);
  if(on)p.rect(x+8,y+3,w-16,h-6,10,c.hover);
  const compact=w<615;
  const ink=c.ink;
  if(compact) {
    p.icon(severity,x+pad+9,cy,19,severity==='critical'?c.red:item.done?c.green:c.orange,2);
  }else p.logo(org,x+pad+20,cy,40);
  const tx=x+pad+(compact?28:54);
  const end=x+w-pad;
  p.icon('right',end-6+(on&&p.animate?3:0),cy,16,on?c.primary:c.faint,2);
  if(!compact)p.status(status,end-111,cy,severity,'right');
  if(w>410)p.text(item.age,end-36,cy,13,500,c.sub,'right');
  const avail=end-tx-(compact?w>410?88:20:224);
  if(w>940&&!stale){
    p.text(title,tx,cy-10,15,700,on?c.primary:ink,'left',avail*.52);
    p.text(showOrg?customers[org]:scope(item),tx,cy+12,13,500,c.sub,'left',avail*.52);
    p.text(showOrg?scope(item):item.subject,tx+avail*.55,cy,14,600,c.sub,'left',avail*.22);
    p.text(item.done?'Verifisert':item.ticket?'Atera #'+item.ticket:'Uten sak',tx+avail*.8,cy,13,600,item.ticket?c.primary:c.sub,'left',avail*.2);
  }else{
    const size=w<480?14:15;
    const lines=p.lines(title,avail,size,700);
    const top=lines.length>1?cy-20:cy-11;
    lines.slice(0,2).forEach((line,i)=>p.text(line,tx,top+18*i,size,700,on?c.primary:ink,'left',avail));
    const meta=w<350?sub.replace('Hele organisasjonen','Alle').replace('Atera #','#'):sub;
    p.text(meta,tx,lines.length>1?cy+19:cy+11,13,500,c.sub,'left',avail);
  }
  if(s.focusAt && s.focusKey===key&&p.animate&&p.t-s.focusAt<540) {
    g.save();g.globalAlpha*=1-ease((p.t-s.focusAt)/540);
    p.rect(x+8,y+3,w-16,h-6,10,c.tint);g.restore();
  }
}
function rowList(p,rows,x,y,w,{heading='',link=false,showOrg=true,empty='Ingen avvik i dette utvalget',min=0}={}) {
  const {c,s}=p;
  const pad=w<460?16:24, head=heading?60:8, step=w<460?72:74;
  const tween=p.animate&&link?ease((p.t-(s.expandAt??-1000))/380):1;
  const visibleCount=link>4?mix(s.attentionAll?4:link,rows.length,tween):rows.length;
  const height=Math.max(min,head+Math.max(visibleCount,1)*step+8);
  p.card(x,y,w,height);
  if(heading) p.text(heading,x+pad,y+34,w<460?16:18,800,c.ink,'left',w-pad*2-(link?78:0));
  if(link){
    const right=x+w-pad;
    const expanded=s.attentionAll, canExpand=link>4;
    const text=canExpand?(expanded?'Vis færre':'Vis alle '+link):'Vis køen';
    const label=canExpand?(expanded?'Vis færre':rows.length+' av '+link+' vises. Vis alle'):'Vis hele avvikskøen';
    const on=p.target(canExpand?'attention':'queue:0',label,right-84,y+14,88,40);
    p.text(text,right-23,y+34,13,700,c.primary,'right');
    if(canExpand&&expanded){
      p.g.save();p.g.translate(right-7,y+34);p.g.rotate(Math.PI);p.icon('down',0,0,16,c.primary,2);p.g.restore();
    }else p.icon(canExpand?'down':'arrow',right-7+(on?2:0),y+34,16,c.primary,2);
  }
  if(!rows.length)p.paragraph(empty,x+pad,y+head+step/2-8,w-2*pad,14,c.sub,600);
  const f=p.animate?ease((p.t-s.listAt)/460):1;
  rows.forEach((r,i)=>{
    const yy=y+head+i*step, old=s.positions?.[r.id];
    if(i>0)p.line(x+pad,yy,x+w-pad,yy,c.rule);
    const offset=(old===undefined?12:clamp(old-i,-5,5)*step)*(1-f);
    if(i>=4&&tween<1&&yy+step>y+height)return;
    if(yy+p.dy+offset>p.h+step||yy+p.dy+offset< -step)return;
    const arrival=i>=4&&s.attentionAll&&link&&p.animate?ease((p.t-s.expandAt-(i-4)*80-40)/420):1;
    p.layer(offset-8*(1-arrival),(old===undefined?f:1)*arrival,()=>row(p,r,x,yy,w,step,showOrg));
  });
  return y+height;
}
function home(p,top) {
  const {width:w,left:x,small,compact,s}=p;
  const gap=small?12:20;
  const heroH=small?292:232;
  p.enter(0,()=>terrain(p,x,top,w,heroH));
  let yy=metrics(p,top+heroH+gap)+gap;
  const rows=selectRows(s,1).filter(f=>!f.ticket);
  rows.push(...s.stale.map(org=>({org,id:'gap'+org,gap:true,age:org===3?'3 d':'4 d'})));
  const leftW=compact?w:Math.round((w-16)*.593);
  const min=compact?0:364;
  let end;
  const show=s.attentionAll?rows:rows.slice(0,4);
  p.enter(240,()=>{end=rowList(p,show,x,yy,leftW,{heading:w<360?'Prioritert nå':'Trenger oppmerksomhet',link:rows.length||true,min,
    empty:'Ingen kritiske avvik uten sak eller gamle data'})});
  p.enter(300,()=>weekly(p,compact?x:x+leftW+16,compact?end+gap:yy,compact?w:w-leftW-16,compact?320:min));
  return compact?end+gap+320:end;
}
function segments(p,names,current,prefix,x,y,width) {
  const {s,c}=p;
  const h=44, gap=4, track=(width-2*gap)/names.length;
  p.rect(x,y,width,h,12,c.well,c.edge);
  const f=p.animate && s.segment===prefix?ease((p.t-s.segmentAt)/360):1;
  const a=mix(s.lastSegment??current,current,f);
  p.rect(x+gap+a*track,y+gap+1,track,h-2*gap,9,c.shadow);
  p.rect(x+gap+a*track,y+gap,track,h-2*gap,9,c.panel,c.edge);
  names.forEach((name,i)=>{
    const sx=x+gap+i*track;
    const on=p.target(prefix+':'+i,name,sx,y+gap,track,h-2*gap,current===i);
    p.text(name,sx+track/2,y+22,track<94?12:13,current===i?800:600,current===i||on?c.primary:c.sub,'center',track-4);
  });
}
function queue(p,top) {
  const {left:x,width:w,small,c,s}=p;
  const names=small?['Alle','Kritisk',p.tiny?'Varsel':'Varsler','Uten sak','Løst']:filters.map((f,i)=> f+'  '+selectRows(s,i).length);
  segments(p,names,s.filter,'filter',x,top,Math.min(w,600));
  const items=selectRows(s);
  const line=top+72;
  p.text(items.length+' avvik  ·  '+new Set(items.map(f=>f.org)).size+' kunder',x,line,13,600,c.sub);
  const key='sort',end=x+w;
  const label=s.sortByName?'Kunde':'Prioritet';
  const on=p.target(key,'Sorter etter '+(s.sortByName?'prioritet':'kunde'),end-106,line-20,106,40);
  p.icon('sort',end-p.measure(label,13,700)-20,line,16,on?c.primary:c.sub);
  p.text(label,end-2,line,13,700,on?c.primary:c.sub,'right');
  return rowList(p,items,x,top+98,w);
}
function customerList(p,top,reportMode=false) {
  const {s,c,small,left:x,width:w}=p, pad=small?14:24;
  const selected=reportMode?Number(s.month):s.customerFilter;
  const list=reportMode?selectCustomers(s,0):selectCustomers(s);
  const labels=reportMode?['Uke','Måned']:clientFilters;
  segments(p,labels,selected,reportMode?'month':'clientFilter',x,top,Math.min(w,reportMode?228:392));
  const cy=top+72;
  p.text(reportMode?report(0,s.month).dates:list.length+' kunder',x,cy,13,600,c.sub);
  if(reportMode&&!small)p.text('Ferdige rapporter  ·  '+list.length,x+w,cy,13,600,c.sub,'right');
  const y=top+98, step=76, height=Math.max(1,list.length)*step+16;
  p.card(x,y,w,height);
  if(!list.length)p.text('Alle kundene har ferske data',x+pad,y+46,14,600,c.sub,'left',w-2*pad);
  list.forEach((org,i)=>{
    const yy=y+8+i*step, cy=yy+step/2, end=x+w-pad;
    if(cy+p.dy < -step || cy+p.dy>p.h+step)return;
    const stale=s.stale.includes(org), rows=selectRows(s,0,org);
    const period=p.tiny&&s.month?'Nov. 2026':report(org,s.month).period;
    const subtitle=reportMode?period+'  ·  '+(report(org,s.month).incomplete?'Med forbehold':'Klar'):
      numberOfPCs(org)+' PC-er  ·  '+rows.length+' åpne avvik';
    const key=(reportMode?'report:':'org:')+org;
    const on=p.target(key,customers[org]+' · '+subtitle+(stale&&!reportMode?' · Gamle data':''),x+4,yy,w-8,step);
    if(on)p.rect(x+8,yy+2,w-16,step-4,12,c.hover);
    if(i)p.line(x+pad,yy,end,yy,c.rule);
    p.logo(org,x+pad+20,cy);
    p.text(customers[org],x+pad+54,cy-11,small?14:15,700,on?c.primary:c.ink,'left',w-2*pad-78);
    p.text(small&&stale&&!reportMode?'Gamle data  ·  '+numberOfPCs(org)+' PC-er':subtitle,x+pad+54,cy+12,13,500,small&&stale&&!reportMode?c.orange:c.sub,'left',w-2*pad-70);
    if(!small) {
      if(reportMode)p.text('Vis rapport',end-32,cy,14,700,c.primary,'right');
      else p.status(stale?'Gamle data':'Ferske data',end-32,cy,stale?'clock':'okay','right');
    }
    p.icon('right',end-6,cy,16,c.faint);
  });
  return y+height;
}
function customerPage(p,top) {
  const {s,c,left:x,width:w,small}=p;
  const org=s.org, stale=s.stale.includes(org);
  const isPC=org===10, count=numberOfPCs(org), pad=small?16:24;
  const h=small?240:164;
  p.card(x,top,w,h);
  p.text('Datakilder',x+pad,top+32,18,800);
  p.status(stale?'Gamle data':'Ferske data',x+w-pad,top+32,stale?'clock':'okay','right');
  for(const i of [0,1]){
    const cy=top+82+44*i;
    const gap=stale&&isPC===!!i;
    p.icon(i?'pc':'cloud',x+pad+10,cy,20,gap?c.orange:c.primary);
    p.text(i?'Windows':'Microsoft 365',x+pad+32,cy,small?13:15,700);
    const value=i?(gap?count-1:count)+' av '+count+' ferske':gap?'3 dager siden':'I dag kl. 10:37';
    p.text(value,small?x+w-pad:x+235,cy,13,600,gap?c.orange:c.sub,small?'right':'left');
  }
  const btnW=small?w-2*pad:200, bx=small?x+pad:x+w-pad-btnW, by=small?top+172:top+80;
  if(!small) {
    p.line(x+pad,top+105,x+(w>860?w*.48:w*.54),top+105,c.rule);
    if(w>860) {
      const start=x+w*.52;
      for(let i=0;i<count;i++){
        const tick=Math.min(13,(w*.22)/count);
        const fill=stale&&isPC&&i===count-1?c.amber:c.teal;
        const progress=p.animate?ease((p.age-80-35*i)/400):1;
        p.rect(start+tick*i,top+137-22*progress,tick-4,22*progress,2,fill);
      }
      p.text(stale&&!isPC?'Siste svar 8. desember':'Siste svar i dag',start,top+82,13,600,c.sub);
    }
  }
  if(stale)p.button('refresh:'+org,'Be om nye data',bx,by,btnW,42,'primary','renew');
  else p.button('report:'+org,'Vis ukerapport',bx,by,btnW,42,'soft','file');
  return rowList(p,selectRows(s,0,org),x,top+h+16,w,{heading:'Åpne avvik',showOrg:false});
}
