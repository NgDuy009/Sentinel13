'use strict';
(() => {
  const restore=document.querySelector('#restore-form');
  if(restore){
    const code=new URLSearchParams(location.hash.slice(1)).get('code');
    if(code && /^[a-f0-9]{64}$/.test(code)){
      restore.elements.code.value=code;
      document.getElementById('code-row').hidden=true;
      history.replaceState(null,'',location.pathname+location.search);
    }
    const {new_password:pw,confirm}=restore.elements;
    const match=()=>confirm.setCustomValidity(pw.value===confirm.value?'':'Mật khẩu chưa khớp.');
    pw.oninput=confirm.oninput=match;
  }
  const dlg=document.querySelector('#help-dialog');
  if(dlg) {
    const name=document.querySelector('.gate-form input[name=username]');
    document.addEventListener('click',event=>{
      if(!event.target.closest('[data-open-help],[data-help-link]'))return;
      const who=dlg.querySelector('[name=support_user]');
      if(who.value!==name.value.trim())dlg.querySelector('form').reset();
      who.value=name.value.trim();
      dlg.showModal();
      (who.value?dlg.querySelector('[name=support_name]'):who).focus();
    });
    dlg.querySelector('.close-help').onclick=()=>dlg.close();
    dlg.querySelector('form').onsubmit=()=>{dlg.querySelector('button.primary').disabled=true};
  }
  const box=document.getElementById('gate-status');
  if(box&&document.querySelector('.gate-feedback'))history.replaceState(null,'',location.href);
  if(!box||!box.dataset.nonce)return;
  const name=document.querySelector('.gate-form [name=username]'),original=name.value.trim().toLowerCase();
  const syncName=()=>box.hidden=name.value.trim().toLowerCase()!==original;
  name.addEventListener('input',syncName);
  let watch=box.dataset.watch==='1',timer,busy=false;
  function schedule(delay){
    clearTimeout(timer);
    if(watch&&!document.hidden)timer=setTimeout(update,delay);
  }
  async function update(){
    if(busy||!watch||document.hidden)return;
    busy=true;
    const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),7500);
    let delay=3500;
    try{
      const r=await fetch('index.php?page=gate_status',{cache:'no-store',headers:{'X-Sentinel-Gate':box.dataset.nonce},signal:controller.signal});
      if(r.status===403){watch=false;box.replaceChildren();return}
      if(!r.ok)throw Error();
      const result=await r.json();
      if(result.nonce!==box.dataset.nonce){watch=false;box.replaceChildren();return}
      watch=result.watch;
      if(result.state!==box.dataset.state){
        if(['done','unlocked','changed','open_pending'].includes(result.state))document.querySelector('.gate-form > .gate-feedback:not(.tone-limit)')?.remove();
        const t=document.createElement('template');t.innerHTML=result.html;
        if(t.content.querySelector('script,object,iframe,base,link,style,form'))throw Error();
        box.replaceChildren(t.content);box.dataset.state=result.state;syncName();
      }
      window.sentinelSetClock(result.at);
      box.querySelector('.sync-failed')?.remove();
    }catch{
      delay=6000;
      if(!box.querySelector('.sync-failed')){
        const el=document.createElement('small');el.className='sync-failed';el.textContent='Mất kết nối. Đang thử lại…';box.append(el);
      }
    }finally{clearTimeout(timeout);busy=false;schedule(delay)}
  }
  document.addEventListener('visibilitychange',()=>schedule(100));
  window.addEventListener('pageshow',()=>schedule(200));
  const tick=setInterval(()=>{
    if(!watch){clearInterval(tick);return}
    if(document.hidden)return;
    window.sentinelUpdateCountdowns();
    const end=box.querySelector('[data-until]');
    if(end&&Number(end.dataset.until)<=window.sentinelNow()&&!end.dataset.checked){end.dataset.checked='1';schedule(0)}
  },1000);
  schedule(3500);
})();
