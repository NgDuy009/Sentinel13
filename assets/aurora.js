'use strict';
(()=>{
  const menu=document.querySelector('.menu-btn'),sidebar=document.querySelector('.sidebar');
  if(menu&&sidebar){const sync=()=>menu.setAttribute('aria-expanded',String(sidebar.classList.contains('open')));new MutationObserver(sync).observe(sidebar,{attributes:true,attributeFilter:['class']});document.addEventListener('keydown',e=>{if(e.key==='Escape'&&sidebar.classList.contains('open')){sidebar.classList.remove('open');menu.focus();}});window.matchMedia('(max-width:800px)').addEventListener?.('change',()=>{sidebar.classList.remove('open');sync();});}
  document.querySelectorAll('.settings-menu').forEach(menuEl=>{document.addEventListener('click',e=>{if(!menuEl.contains(e.target))menuEl.removeAttribute('open');});menuEl.querySelector('summary')?.addEventListener('keydown',e=>{if(e.key==='Escape')menuEl.removeAttribute('open');});});
})();
// Recovery codes: clipboard is optional, selection is always available.
document.querySelector('[data-copy-recovery]')?.addEventListener('click',async e=>{const text=[...document.querySelectorAll('.recovery-grid code')].map(c=>c.textContent).join('\n');try{await navigator.clipboard.writeText(text);e.target.textContent='Đã sao chép';}catch{e.target.textContent='Hãy chọn và sao chép mã thủ công';}});

(()=>{const field=document.querySelector('[data-mail-token]');if(!field)return;const token=new URLSearchParams(location.hash.slice(1)).get('code');if(token&&/^[a-f0-9]{64}$/.test(token)){field.value=token;history.replaceState(null,'',location.pathname+location.search);}else{const form=field.closest('form');form.querySelectorAll('button').forEach(x=>x.disabled=true);const p=document.createElement('p');p.className='notice danger';p.textContent='Liên kết thiếu mã xác minh. Hãy mở lại thư gốc.';form.prepend(p);}})();
