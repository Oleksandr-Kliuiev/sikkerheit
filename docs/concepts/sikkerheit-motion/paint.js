// The browser and the motion study share one set of layout and animation measurements.
const light = {
  page:'#f4f6f9', panel:'#ffffff', ink:'#112039', sub:'#50617b', faint:'#63718a',
  edge:'#e0e6ef', rule:'#e9edf4', hover:'#f2f6fd', well:'#f1f4f8',
  primary:'#205ada', tint:'#eaf1ff', action:'#155ada', shadow:'#102c5208', mask:'#07183075',
  red:'#bc3048', orange:'#935203', green:'#08745d', tintRed:'#ffedf0', tintOrange:'#fff3da', tintGreen:'#dff8ef',
  coral:'#f55266', amber:'#ec9915', teal:'#0bb498', blue:'#4077f7', wash:'#fbfcfe',
};
const dark = {
  page:'#0a1423', panel:'#111f32', ink:'#edf4ff', sub:'#b6c5df', faint:'#9aaec9',
  edge:'#273952', rule:'#22334a', hover:'#192e49', well:'#1c2e45',
  primary:'#91b8ff', tint:'#213a60', action:'#2361db', shadow:'#00000014', mask:'#030d1db3',
  red:'#ff98a4', orange:'#ffca70', green:'#67e2c2', tintRed:'#402335', tintOrange:'#3a2e21', tintGreen:'#133c39',
  coral:'#ff7385', amber:'#ffbd4f', teal:'#34d4b7', blue:'#6599ff', wash:'#142339',
};
const paths = {
  grid:'M3 4.5Q3 3 4.5 3H9Q10 3 10 4V9Q10 10 9 10H4Q3 10 3 9Z M14 4Q14 3 15 3H20Q21 3 21 4V9Q21 10 20 10H15Q14 10 14 9Z M3 15Q3 14 4 14H9Q10 14 10 15V20Q10 21 9 21H4Q3 21 3 20Z M14 15Q14 14 15 14H20Q21 14 21 15V20Q21 21 20 21H15Q14 21 14 20Z',
  inbox:'M3 12 6 4H18L21 12V19Q21 20 20 20H4Q3 20 3 19Z M3 12H8L10 15H14L16 12H21',
  building:'M3 21H22 M5 21V4Q5 3 6 3H14V21 M14 8H20V21 M8.5 7H10.5 M8.5 11H10.5 M8.5 15H10.5 M17 12H17.5 M17 16H17.5',
  file:'M5 4Q5 2 7 2H14L20 8V20Q20 22 18 22H7Q5 22 5 20Z M14 2V8H20 M9 17V14 M12.5 17V11 M16 17V13',
  search:'M16.5 16.5 21.5 21.5 M18.5 10.6A7.9 7.9 0 1 1 2.7 10.6A7.9 7.9 0 1 1 18.5 10.6Z',
  moon:'M20.7 14.5A9 9 0 0 1 9.5 3.3 9 9 0 1 0 20.7 14.5Z',
  sun:'M17 12A5 5 0 1 1 7 12A5 5 0 1 1 17 12 M12 1V3 M12 21V23 M1 12H3 M21 12H23 M4 4L5.5 5.5 M18.5 18.5L20 20 M4 20L5.5 18.5 M18.5 5.5L20 4',
  arrow:'M4 12H20 M14 6L20 12L14 18', upRight:'M5 19L19 5 M6 5H19V18',
  right:'M9 5L16 12L9 19', down:'M5 9L12 16L19 9', back:'M20 12H4 M10 6L4 12L10 18',
  critical:'M8 2H16L22 8V16L16 22H8L2 16V8Z M12 7V13 M12 17V17.1',
  warning:'M10.4 4Q12 1 13.6 4L22 19Q23 21 20.5 21H3.5Q1 21 2 19Z M12 9V14 M12 17.5V17.6',
  okay:'M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12 M7.5 12L10.5 15L16.8 8.5',
  clock:'M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12 M12 6V12L16.5 14.5',
  shield:'M12 2 3.5 5.2V11Q3.5 18 12 22Q20.5 18 20.5 11V5.2Z M8 11.5L11 14.5L16.5 9',
  pause:'M7 5H10V19H7Z M14 5H17V19H14Z', play:'M6 4Q6 2.7 7.5 3.5L20 11.2Q21.5 12 20 12.8L7.5 20.5Q6 21.3 6 20Z',
  stop:'M5 5H19V19H5Z', cross:'M6 6L18 18 M6 18L18 6', check:'M4 12L9.5 17.5L20 6',
  renew:'M4 10A8.5 8.5 0 0 1 18.5 6L21 9 M21 3V9H15 M20 14A8.5 8.5 0 0 1 5.5 18L3 15 M3 21V15H9',
  pc:'M3 3.5H21V16H3Z M12 16V20 M7 20.5H17',
  cloud:'M6.5 18A5 5 0 0 1 6 8A7 7 0 0 1 19.5 10A4 4 0 0 1 19 18Z',
  sort:'M7 4V20 M3 8L7 4L11 8 M17 4V20 M13 16L17 20L21 16',
  ticket:'M2 5H22V10A2 2 0 1 0 22 14V19H2V14A2 2 0 1 0 2 10Z M15 5V8 M15 11V13 M15 16V19',
  calendar:'M3 6Q3 4 5 4H19Q21 4 21 6V19Q21 21 19 21H5Q3 21 3 19Z M7 2V7 M17 2V7 M3 10H21 M8 14H9 M13 14H14 M8 17H9',
  pulse:'M2 12H7L10 4L14 20L17 12H22',
  print:'M6 8V3H18V8 M6 17H2V8H22V17H18 M6 14H18V21H6Z M18 11H18.1',
  command:'M9 9V6A3 3 0 1 0 6 9H18A3 3 0 1 0 15 6V18A3 3 0 1 0 18 15H6A3 3 0 1 0 9 18Z',
  forward:'M5 12H19 M14 7L19 12L14 17',
};
const icons = {};
const clamp = (v, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v));
const mix = (a, b, f) => a + (b-a)*f;
const ease = v => 1 - (1-clamp(v)) ** 4;
const smooth = v => (v=clamp(v), v*v*(3-2*v));
const TAU = 2 * Math.PI;
function box(g, x, y, w, h, r) {
  g.beginPath();
  g.roundRect(x, y, w, h, r);
}
function font(size, weight, mono) {
  return mono ? '500 ' + size + 'px Plex,monospace' : weight + ' ' + size + 'px Manrope,Arial,sans-serif';
}
function curve(g, points) {
  g.beginPath();
  g.moveTo(...points[0]);
  for (let i=1;i<points.length;i++) {
    const a=points[i-1], b=points[i], dx=(b[0]-a[0])*.43;
    g.bezierCurveTo(a[0]+dx,a[1],b[0]-dx,b[1],b[0],b[1]);
  }
}
class Paint {
  constructor(g, state, w, h, t, scroll) {
    this.g=g;this.s=state;this.w=w;this.h=h;this.t=t;this.scroll=scroll;
    this.c=state.dark ? dark : light;
    this.small=w<700;this.compact=w<980;this.tiny=w<370;
    this.left=Math.max(this.small?16:w<1050?24:40, Math.round((w-1296)/2));
    this.width=w-this.left*2;
    this.header=this.small?60:72;
    this.bottom=this.small?68:0;
    this.targets=[];this.reading=[];this.dy=0;
    this.animate=!state.reduced;
    this.age=this.animate ? t-state.entered : 10000;
    this.hover=state.pointer;
    this.g.lineJoin='round';this.g.lineCap='round';
  }
  rect(x,y,w,h,r,fill,stroke) {
    const g=this.g;
    box(g,x,y,w,h,r);
    if(fill){g.fillStyle=fill;g.fill()}
    if(stroke){g.strokeStyle=stroke;g.lineWidth=1;g.stroke()}
  }
  card(x,y,w,h,r=16) {
    const c=this.c;
    this.rect(x,y+2,w,h,r,c.shadow);
    this.rect(x+.5,y+.5,w-1,h-1,r,c.panel,c.edge);
  }
  line(x,y,a,b,color,width=1) {
    const g=this.g;
    g.beginPath();g.moveTo(x,y);g.lineTo(a,b);
    g.lineWidth=width;g.strokeStyle=color;g.stroke();
  }
  dot(x,y,r,fill,stroke,width=1) {
    const g=this.g;
    g.beginPath();g.arc(x,y,r,0,TAU);g.fillStyle=fill;g.fill();
    if(stroke){g.lineWidth=width;g.strokeStyle=stroke;g.stroke()}
  }
  icon(name,x,y,size,color,weight=1.8) {
    const g=this.g;
    const path=icons[name] ||= new Path2D(paths[name]);
    g.save();g.translate(x-size/2,y-size/2);g.scale(size/24,size/24);
    if (['play','pause','stop'].includes(name)){g.fillStyle=color;g.fill(path)}
    else{g.strokeStyle=color;g.lineWidth=weight;g.stroke(path)}
    g.restore();
  }
  measure(value,size,weight=600,mono=false) {
    this.g.font=font(size,weight,mono);
    return this.g.measureText(String(value)).width;
  }
  text(value,x,y,size=14,weight=600,color=this.c.ink,align='left',max=Infinity,mono=false) {
    const g=this.g;
    if(max<=0) return 0;
    g.font=font(size,weight,mono);
    let str=String(value), w=g.measureText(str).width;
    if (w>max) {
      let n=str.length;
      do { n-- } while(n>0 && g.measureText(str.slice(0,n)+'…').width>max);
      str=str.slice(0,n).trimEnd()+'…';w=g.measureText(str).width;
    }
    g.fillStyle=color;g.textBaseline='alphabetic';g.textAlign=align;
    g.fillText(str,x,y+size*.35);
    return w;
  }
  lines(str,width,size,weight=500) {
    const lines=[];
    let line='';
    for(const word of str.split(' ')) {
      const test=line?line+' '+word:word;
      if(line&&this.measure(test,size,weight)>width){lines.push(line);line=word}
      else line=test;
    }
    lines.push(line);
    return lines;
  }
  paragraph(str,x,y,width,size=14,color=this.c.sub,weight=500,step=22) {
    for(const line of this.lines(str,width,size,weight)){
      this.text(line,x,y,size,weight,color,'left',width);y+=step;
    }
    return y;
  }
  target(key,label,x,y,w,h,pressed) {
    const rect={key,label,x,y:y+this.dy,w,h,pressed};
    this.targets.push(rect);
    return this.hover===key;
  }
  button(key,label,x,y,w,h,kind='soft',icon=null) {
    const c=this.c, primary=kind==='primary',ghost=kind==='ghost',on=this.target(key,label,x,y,w,h);
    const fill=primary?(on?'#0d49b8':c.action):ghost?(on?c.well:null):(on?c.hover:c.panel);
    const color=primary?'#fff':ghost?c.primary:c.ink;
    const cy=y+h/2, size=h<40?13:14, shift=on&&this.animate?1:0;
    this.rect(x,y-shift,w,h,10,fill,ghost||primary?null:c.edge);
    if(icon) this.icon(icon,x+(w-this.measure(label,size,700)-24)/2+8,cy-shift,17,color,2);
    this.text(label,x+w/2+(icon?12:0),cy-shift,size,700,color,'center',w-(icon?34:12));
  }
  tool(key,label,icon,x,y,size=40,active=false) {
    const on=this.target(key,label,x-size/2,y-size/2,size,size);
    if(on||active)this.rect(x-size/2,y-size/2,size,size,10,this.c.well);
    this.icon(icon,x,y,20,on?this.c.primary:this.c.sub);
  }
  status(label,x,y,kind,align='left') {
    const c=this.c;
    const [ink,fill,icon] = {
      critical:[c.red,c.tintRed,'critical'],warning:[c.orange,c.tintOrange,'warning'],
      okay:[c.green,c.tintGreen,'okay'], clock:[c.orange,c.tintOrange,'clock'],
      neutral:[c.sub,c.well,null],info:[c.primary,c.tint,'pulse'],
    }[kind];
    const w=Math.ceil(this.measure(label,12,700))+(icon?38:20);
    const left=x-(align==='right'?w:0);
    this.rect(left,y-13,w,26,8,fill);
    if(icon)this.icon(icon,left+16,y,14,ink,2);
    this.text(label,left+(icon?28:10),y,12,700,ink);
    return w;
  }
  logo(id,x,y,size=40) {
    const colors=['#305cdc','#038579','#8051d6','#d36429','#195e9e','#d64777','#357a45','#9744bd'];
    const color=colors[id%colors.length], g=this.g;
    this.rect(x-size/2,y-size/2,size,size,11,color+(this.s.dark?'42':'14'));
    g.save();g.translate(x,y);g.scale(size/40,size/40);
    g.fillStyle=this.s.dark?['#95baff','#52e1c4','#c7a7ff','#ffac74','#7ec2ff','#ffa1bc','#7dde91','#dfa7ff'][id%8]:color;
    const mark=[
      'M-10 9V-9H-5L5 2V-9H10V9H5L-5-2V9Z',
      'M0-12L3-4L11-6L6 0L11 6L3 4L0 12L-3 4L-11 6L-6 0L-11-6L-3-4Z',
      'M-10-10H-3V10H-10Z M0-10H3Q10-10 10-5Q10-1 3-1H0Z M0 1H4Q11 1 11 5.5Q11 10 4 10H0Z',
      'M-12 9L-1-10L2-5L-6 9Z M-3 9L4-3L11 9Z',
      'M-11-6Q-5-12 1-8T11-8V-3Q6 1 0-3T-11-1Z M-11 3Q-5-3 1 1T11 1V6Q6 10 0 6T-11 8Z',
      'M-1-11H8L1-2H9L-5 12L-2 3H-10Z',
    ][id%6];
    g.fill(new Path2D(mark));g.restore();
  }
  // Carry controls along with a moving group. Hit regions stay aligned throughout the transition.
  layer(dy,opacity,draw) {
    const g=this.g;
    g.save();g.globalAlpha*=clamp(opacity);g.translate(0,dy);this.dy+=dy;
    draw();this.dy-=dy;g.restore();
  }
  enter(delay,draw) {
    const f=ease((this.age-delay)/560);
    this.layer(16*(1-f),f,draw);
  }
  number(value,from,x,y,size,weight=800,color=this.c.ink,start=this.s.entered) {
    const elapsed=this.t-start;
    const f=this.animate?ease(elapsed/(start===this.s.entered?890:540)):1;
    if(f===1||from===value) return this.text(value,x,y,size,weight,color);
    const g=this.g, n=mix(from,value,f), a=Math.floor(n), frac=n-a;
    g.save();g.beginPath();g.rect(x-1,y-size*.56,4*size,size*1.12);g.clip();
    this.layer(-frac*size,1-frac,()=>this.text(a,x,y,size,weight,color));
    this.layer((1-frac)*size,frac,()=>this.text(a+1,x,y,size,weight,color));
    g.restore();
  }
}
