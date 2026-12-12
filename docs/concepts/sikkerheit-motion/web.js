// Canvas is the animated visual surface. Real controls above it handle pointer input,
// text entry, keyboard activation, focus and accessible names without pixel hit tests.
(() => {
  const picture=document.getElementById('picture'), g=picture.getContext('2d',{alpha:false});
  const layer=document.getElementById('targets'), spacer=document.getElementById('scroll');
  const heading=document.querySelector('h1'), readout=document.getElementById('readout');
  const media=matchMedia('(prefers-reduced-motion: reduce)');
  const s={...initial(performance.now()),systemReduced:media.matches,reduced:media.matches};
  let w,h,frame,lastTime=-100,request=0,dirty=true,until=0,activeDialog=null;
  let tiltTarget=0,touch=0,queryField=null,oldHeading='',lastMessage='',modalKind='';
  const nodes=new Map();
  function schedule(duration=0) {
    dirty=true;
    until=Math.max(until,performance.now()+duration);
    if(!request)request=requestAnimationFrame(draw);
  }
  function size() {
    const scale=clamp(devicePixelRatio||1,1,2);
    w=document.documentElement.clientWidth;h=window.innerHeight;
    picture.width=Math.round(w*scale);picture.height=Math.round(h*scale);
    g.setTransform(scale,0,0,scale,0,0);
    schedule();
  }
  function reposition(node,r) {
    const pos=[r.x,r.y,r.w,r.h].map(Math.round);
    const signature=pos.join(',');
    if(node.dataset.rect===signature)return;
    node.dataset.rect=signature;
    Object.assign(node.style,{left:pos[0]+'px',top:pos[1]+'px',width:pos[2]+'px',height:pos[3]+'px'});
  }
  function speak(msg) {
    if(lastMessage===msg)return;
    lastMessage=msg;
    readout.textContent=msg;
  }
  function input(p) {
    if(!p.input){
      if(queryField)queryField.remove();
      queryField=null;
      return;
    }
    if(!queryField) {
      queryField=document.createElement('input');
      queryField.type='search';queryField.autocomplete='off';queryField.spellcheck=false;
      queryField.setAttribute('aria-label','Søk etter kunde, avvik eller side');
      queryField.placeholder=p.small?'Søk':'Søk etter kunde, avvik eller side';
      queryField.addEventListener('input',()=>{
        s.query=queryField.value;s.match=0;s.offset=0;
        speak(results(s).length+' treff vises');schedule();
      });
      layer.prepend(queryField);
      queryField.focus({preventScroll:true});
    }
    queryField.style.color=p.c.ink;
    queryField.style.opacity=String(p.input.alpha);
    reposition(queryField,p.input);
  }
  function sync(p) {
    const d=s.modal, title=p.modal?.title??(s.org===null?pages[s.page]:customers[s.org]);
    const kind=d?.step||d?.type||'';
    const changed=d!==activeDialog||kind!==modalKind;
    if(title!==oldHeading){
      heading.textContent=title;
      document.title=title+' · Sikkerheit';
      oldHeading=title;
      if(d)layer.setAttribute('aria-label',title);
    }
    if(changed) {
      activeDialog=d;modalKind=kind;
      if(d) {
        layer.setAttribute('role','dialog');layer.setAttribute('aria-modal','true');
        layer.setAttribute('aria-label',title);
      }else {
        for(const a of ['role','aria-modal','aria-label'])layer.removeAttribute(a);
      }
    }
    input(p);
    const used=new Set();
    let last=queryField;
    for(const r of p.targets) {
      used.add(r.key);
      let b=nodes.get(r.key);
      if(!b) {
        b=document.createElement('button');b.type='button';b.dataset.key=r.key;
        b.addEventListener('click',()=>choose(r.key));
        b.addEventListener('focus',()=>{
          if(!b.matches(':focus-visible'))return;
          const target=s.targets.find(v=>v.key===r.key);
          if(!target)return;
          const {y,h:height}=target;
          if(frame.modal) {
            const m=frame.modal;
            s.offset+=Math.max(0,y+height-(m.y+m.h-6))+Math.min(0,y-m.y-6);
          } else if(frame.targets.indexOf(target)>=frame.headerControls) {
            const offset=Math.max(0,y+height-(h-frame.bottom-4))+Math.min(0,y-frame.header-4);
            if(offset)window.scrollBy(0,offset);
          }
          s.pointer=r.key;schedule();
        });
        nodes.set(r.key,b);
      }
      if(b.getAttribute('aria-label')!==r.label)b.setAttribute('aria-label',r.label);
      if(r.pressed!==undefined)b.setAttribute('aria-pressed',String(r.pressed));
      if(b.previousElementSibling!==last||b.parentNode!==layer)layer.insertBefore(b,last?last.nextSibling:layer.firstElementChild);
      last=b;
      reposition(b,r);
      const lo=d?p.modal.y:p.targets.indexOf(r)<p.headerControls?0:p.header;
      const hi=d?p.modal.y+p.modal.h:p.targets.indexOf(r)<p.headerControls?h:h-p.bottom;
      const above=Math.max(0,lo-r.y), below=Math.max(0,r.y+r.h-hi);
      b.style.clipPath=above||below?'inset('+above+'px 0 '+below+'px)':'none';
      b.style.pointerEvents=d?.closing?'none':'auto';
    }
    for(const [key,b] of nodes) if(!used.has(key)) {b.remove();nodes.delete(key)}
    if(changed&&!s.playing&&!queryField){
      const target=d?nodes.get('dismiss'):nodes.get(s.focusKey)||nodes.get('page:'+s.page);
      target?.focus({preventScroll:true});
    }
    const summary=p.reading.join(' ');
    const message=s.toast?.text||summary||(s.playing?'Demoen spilles av. Trykk Escape for å stoppe.':title);
    if(message!==lastMessage)speak(message);
  }
  function draw(t) {
    request=0;
    if(document.hidden||!w||!h)return;
    const active=s.playing||s.modal?.step==='progress'||s.modal?.closing||s.toast||(!s.reduced&&(
      t<until||(!s.modal&&s.page===0&&s.scroll<400)));
    if(active||dirty){
      const interactive=t<until||s.playing;
      if(dirty||t-lastTime>=(interactive?14:32)) {
        lastTime=t;dirty=false;
        s.tilt=mix(s.tilt,s.reduced?0:tiltTarget,.1);
        frame=render(g,s,w,h,t);
        const height=Math.max(h,Math.ceil(frame.content));
        if(spacer.style.height!==height+'px')spacer.style.height=height+'px';
        document.documentElement.style.overflowY=s.modal||s.playing?'hidden':'';
        if(s.scroll>height-h){s.scroll=height-h;schedule()}
        if(Math.abs(scrollY-s.scroll)>1)window.scrollTo(0,s.scroll);
        if(document.documentElement.clientWidth!==w){size();return}
        sync(frame);
      }
      if(active&&!request)request=requestAnimationFrame(draw);
    }
  }
  function choose(key) {
    const t=performance.now();
    if(s.playing){endDemo(s,t);schedule(1800);return}
    const r=s.targets?.find(v=>v.key===key);
    act(s,key,t,r);
    tiltTarget=0;
    schedule(1900);
  }
  window.addEventListener('pointermove',event=>{
    if(s.playing||event.pointerType==='touch')return;
    const key=event.target.dataset?.key;
    tiltTarget=(event.clientX/w-.5)*2;
    if(key!==s.pointer){s.pointer=key;schedule()}
  });
  window.addEventListener('pointerdown',event=>{
    if(!s.modal||s.playing||event.target.closest('button,input'))return;
    const m=frame.modal;
    if(event.clientX<m.x||event.clientX>m.x+m.w||event.clientY<m.y||event.clientY>m.y+m.h)choose('dismiss');
  });
  window.addEventListener('scroll',()=>{
    if(!s.modal&&!s.playing){s.scroll=Math.max(0,scrollY);schedule()}
  },{passive:true});
  function scrollDialog(delta) {
    if(!frame?.modal)return;
    s.offset=clamp(s.offset+delta,0,frame.modal.max);schedule();
  }
  window.addEventListener('wheel',e=>{
    if(s.modal){e.preventDefault();scrollDialog(e.deltaY)}
  },{passive:false});
  window.addEventListener('touchstart',e=>{touch=e.touches[0].clientY},{passive:true});
  window.addEventListener('touchmove',e=>{
    if(!s.modal||e.touches.length!==1)return;
    e.preventDefault();const y=e.touches[0].clientY;
    scrollDialog(touch-y);touch=y;
  },{passive:false});
  window.addEventListener('keydown',e=>{
    if(s.playing){if(e.key==='Escape'||e.key===' '){e.preventDefault();choose('demo')}return}
    if(e.key==='Escape'){
      if(s.modal||s.org!==null){e.preventDefault();choose('back')}
    }else if(e.key.toLowerCase()==='k'&&(e.metaKey||e.ctrlKey)){
      e.preventDefault();choose(s.modal?.type==='search'?'dismiss':'search');
    }else if(queryField===e.target&&['ArrowDown','ArrowUp','Enter'].includes(e.key)){
      e.preventDefault();
      const list=results(s);
      if(!list.length)return;
      if(e.key==='Enter')choose(list[s.match].key);
      else{
        s.match=(s.match+(e.key==='ArrowDown'?1:-1)+list.length)%list.length;
        s.pointer=null;speak(list[s.match].title);
        s.offset=clamp(142+s.match*56-frame.modal.h,0,frame.modal.max);schedule();
      }
    }else if(s.modal){
      if(s.modal.type==='item'&&!s.modal.ticket&&!s.modal.step&&['ArrowRight','ArrowLeft'].includes(e.key)){
        e.preventDefault();choose(e.key==='ArrowRight'?'next':'prev');
      }
      if(['PageUp','PageDown','ArrowDown','ArrowUp'].includes(e.key)){
        e.preventDefault();scrollDialog(({PageUp:-200,PageDown:200,ArrowUp:-48,ArrowDown:48})[e.key]);
      }
      if(e.key==='Tab'){
        const buttons=[...layer.querySelectorAll('button,input')],i=buttons.indexOf(document.activeElement);
        if((i===0&&e.shiftKey)||(i===buttons.length-1&&!e.shiftKey)){
          e.preventDefault();buttons[e.shiftKey?buttons.length-1:0]?.focus({preventScroll:true});
        }
      }
    }
  });
  window.addEventListener('resize',size);
  media.addEventListener('change',()=>{s.reduced=s.systemReduced=media.matches;schedule()});
  document.addEventListener('visibilitychange',()=>schedule());
  size();
  Promise.all([document.fonts.load('700 16px Manrope'),document.fonts.load('500 13px Plex')])
    .catch(()=>{}).finally(()=>schedule(1900));
})();
