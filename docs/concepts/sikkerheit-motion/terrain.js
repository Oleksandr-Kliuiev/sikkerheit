// Decorative contour height. Position and height never imply a customer's risk.
// One light per customer. Only the amber signals represent a gap in freshness.
const sq = n => n*n;
const hill = (x,centre,size) => Math.exp(-sq((x-centre)/size));
const fract = n => n - Math.floor(n);
function glow(g,x,y,r,hex) {
  const fill=g.createRadialGradient(x,y,0,x,y,r);
  fill.addColorStop(0,hex+'66');fill.addColorStop(.28,hex+'25');fill.addColorStop(1,hex+'00');
  g.fillStyle=fill;g.fillRect(x-r,y-r,r*2,r*2);
}
function terrain(p,x,y,w,h) {
  const {g,s,t,small,compact,tiny}=p;
  const time=p.animate?t/1000:0, intro=ease((p.age+40)/1150);
  const drift=Math.sin(time*.63)*.018+s.tilt*.018;
  const start=x+(small?0:w*(compact?.23:.2)), length=x+w-start;
  const depth=small?140:h, top=y+h-depth;
  const project=(u,v)=>{
    const wave=Math.sin(v*4.1+time*.38)*.022;
    const q=u+drift*(v-.32)+wave;
    const peak=hill(q,.383-v*.195,.127)*hill(v,.24,.49);
    const crest=hill(q,.73+v*.23,.129+v*.052)*hill(v,.3,.45);
    const foothill=hill(q,.64-v*.24,.18)*hill(v,.83,.28);
    const ridge=hill(q,.91+v*.07,.14)*hill(v,.79,.27);
    const grain=.058*Math.sin(25*q-v*6+time*.54)+.02*Math.sin(51*q+8*v+time*.33);
    const level=.56+.62*v+.08*Math.cos(4*v+u*10-time*.42);
    return top+depth*(level-intro*(.353*peak+.44*crest+.31*foothill+.23*ridge+grain))+(1-intro)*34;
  };
  const tx=u=>start+length*u;
  g.save();box(g,x,y,w,h,20);g.clip();
  const sky=g.createLinearGradient(x,y,x+w,y+h*.4);
  sky.addColorStop(0,'#0a1d3f');sky.addColorStop(.4,'#09265f');sky.addColorStop(.72,'#083581');sky.addColorStop(1,'#051e49');
  g.fillStyle=sky;g.fillRect(x,y,w,h);
  glow(g,tx(.8),top+depth*.6,length*.34,'#00c8fc');
  glow(g,tx(.38),top+depth*.63,length*.3,'#1a84ff');
  const pitch=small?24:32;
  for(let i=0;i<length;i+=pitch) for(let j=16;j<depth;j+=pitch) {
    const cx=start+i,cy=top+j;
    if((i/pitch)%4===1&&j===16+pitch) {
      p.line(cx-3,cy,cx+3,cy,'#d1efff4d');p.line(cx,cy-3,cx,cy+3,'#d1efff4d');
    } else p.dot(cx,cy,.8,'#c5ecff38');
  }
  const steps=small?100:204, rows=small?48:84, heights=[];
  const crest=g.createLinearGradient(start,0,x+w,0);
  for(const [at,color] of [[0,'#266abb'],[.18,'#468eff'],[.34,'#43d5ff'],[.51,'#227fff'],
    [.68,'#3694ff'],[.81,'#4af4ec'],[.95,'#24bde4'],[1,'#358af7']]) crest.addColorStop(at,color);
  for(let i=0;i<4;i++){
    const v=[.12,.36,.65,.81][i];
    const u=fract(time*.085*(i%2?1:-1)+.83+i*2.18);
    if(u>0&&u<1)glow(g,tx(u),project(u,v),46,'#1ddcff');
  }
  const pass=clamp((p.age-120)/1700);
  const opacity=g.globalAlpha;
  for(let j=0;j<=rows;j++){
    const v=j/rows;
    const line=[];
    for(let i=0;i<=steps;i++)line.push(project(i/steps,v));
    heights.push(line);
    g.beginPath();
    for(let i=0;i<=steps;i++)g.lineTo(tx(i/steps),line[i]);
    g.lineWidth=j%12===0?1.35:.8;
    g.strokeStyle=crest;
    g.globalAlpha*=.16+.56*hill(v,.26,.27)+.38*hill(v,.79,.17);
    g.stroke();
    g.lineTo(x+w,y+h);g.lineTo(start,y+h);g.closePath();
    g.fillStyle='#0518420c';g.fill();
    g.globalAlpha=opacity;
  }
  for(let i=0;i<=steps;i+=2) {
    g.beginPath();
    for(let j=0;j<=rows;j+=2)g.lineTo(tx(i/steps),heights[j][i]);
    g.strokeStyle='#41d8ff29';g.lineWidth=.7;g.stroke();
    for(let j=i%4;j<=rows;j+=4)p.dot(tx(i/steps),heights[j][i],.78,'#aaf9fc7a');
  }
  if(pass<1) {
    const beam=g.createLinearGradient(tx(pass*1.4-.4),0,tx(pass*1.4),0);
    beam.addColorStop(0,'#3ddfff00');beam.addColorStop(.5,'#5cfbff3d');beam.addColorStop(1,'#3ddfff00');
    g.fillStyle=beam;g.fillRect(start,top,length,depth);
  }
  const shade=g.createLinearGradient(x,y,small?x:x+w,small?y+h:y);
  shade.addColorStop(0,'#091e40');shade.addColorStop(small?.39:compact?.29:.225,'#092046f9');
  shade.addColorStop(small?.73:compact?.57:.5,'#09204600');shade.addColorStop(1,'#09204600');
  g.fillStyle=shade;g.fillRect(x,y,w,h);
  const pins=[];
  customers.forEach((name,i)=>{
    const minU=small?.03:compact?.23:.135;
    let u=minU+fract(i*.618+.073)*(.98-minU),v=.035+fract(i*.733+.06)*.735;
    if(i===3){u=small?.245:compact?.42:.32;v=.48}
    if(i===10){u=small?.73:.782;v=.51}
    const cx=tx(u),cy=project(u,v);
    if(s.stale.includes(i)) {pins.push({cx,cy,name,i});return}
    const r=1.5+.8*Math.sin(i*9.2+time*1.4)+.45;
    if(r>2.15)glow(g,cx,cy,14,'#38fffa');
    p.dot(cx,cy,r,'#bdfbff','#1fdfffa6',1.5);
  });
  for(const {cx,cy,name,i} of pins) {
    const label=small||compact?name.split(' ')[0]:name;
    const ww=p.measure(label,13,700)+54;
    const lx=clamp(cx-ww/2,x+8,x+w-ww-8);
    const ly=Math.max(top+(small?10:18),cy-(small?50:72));
    const on=p.target('org:'+i,name+' · Gamle data',lx,ly,ww,32);
    const pulse=fract(time*.68+i*.08);
    const pin=Math.max(ly+40,cy);
    p.line(cx,ly+32,cx,pin,'#ffe199db',1.2);
    glow(g,cx,pin,26,'#ffb62b');
    p.dot(cx,pin,8+pulse*10,'#ffbf3618','rgba(255,207,102,'+(1-pulse)*.68+')');
    p.dot(cx,pin,5,'#ffc654','#fff6cd',2);
    p.rect(lx,ly,ww,32,9,on?'#1b4b77':'#0a2449e8',on?'#ffda8b':'#abdbff66');
    p.dot(lx+14,ly+16,3.5,'#ffbf48');
    p.text(label,lx+25,ly+16,13,700,'#fff');
    p.icon('upRight',lx+ww-14,ly+16,13,'#bfdaff',2);
  }
  g.restore();
  const pad=small?20:32;
  const baseline=y+(small?31:43);
  p.icon('pulse',x+pad+10,baseline,22,'#63e6ed',2.2);
  p.text('Kunder med ferske data',x+pad+30,baseline,small?14:16,600,'#eaf4ff');
  const count=customers.length-s.stale.length;
  const size=small?46:68, ny=baseline+(small?46:65);
  p.number(count,s.before?.fresh??0,x+pad-2,ny,size,700,'#fff',s.changedAt);
  const slash=x+pad+p.measure(count,size,700)+16;
  p.text('/  '+customers.length,slash,ny+size*.12,small?24:34,600,'#a7c6ec');
  const sub=s.stale.length?'Vis '+s.stale.length+(s.stale.length===1?' kunde':' kunder')+' med gamle data':'Vis alle kunder';
  const ww=p.measure(sub,13,700)+56, cy=y+(small?133:184);
  const focus=p.target(s.stale.length?'customers:2':'customers:0',sub,x+pad,cy-20,ww,40);
  p.rect(x+pad,cy-20,ww,40,10,focus?'#ffffff30':'#ffffff14','#ffffff40');
  p.text(sub,x+pad+14,cy,13,700,'#f8fdff');
  p.icon('arrow',x+pad+ww-21+(focus?3:0),cy,17,'#f5fcff');
  const mx=x+w-(small?26:32), my=y+(small?28:32);
  if(!s.systemReduced){
    const on=p.target('motion',s.reduced?'Slå på bevegelse':'Pause bevegelse',mx-18,my-18,36,36);
    p.dot(mx,my,16,on?'#ffffff3a':'#071a3740','#ffffff47');
    p.icon(s.reduced?'play':'pause',mx,my,16,'#e5f7ff');
  }
}
