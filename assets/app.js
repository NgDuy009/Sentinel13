'use strict';
document.querySelectorAll('[data-reveal]').forEach(btn=>btn.addEventListener('click',()=>{const input=document.getElementById(btn.dataset.reveal);const show=input.type==='password';input.type=show?'text':'password';btn.setAttribute('aria-pressed',String(show));btn.setAttribute('aria-label',show?'Ẩn mật khẩu':'Hiện mật khẩu');if(!btn.querySelector('svg'))btn.textContent=show?'Ẩn':'Hiện';}));
const menu=document.querySelector('.menu-btn'), sidebar=document.querySelector('.sidebar');if(menu&&sidebar){menu.addEventListener('click',()=>sidebar.classList.toggle('open'));document.addEventListener('click',e=>{if(!sidebar.contains(e.target)&&!menu.contains(e.target))sidebar.classList.remove('open');});}
window.sentinelRenderCharts=function(root=document){root.querySelectorAll('.chart').forEach(chart=>{const max=Number(chart.dataset.max)||1;chart.querySelectorAll('.bar').forEach(bar=>{const value=Number(bar.dataset.value)||0;bar.style.height=(value>0?Math.max(2,value/max*100):0)+'%';});});};window.sentinelRenderCharts();
let clockOrigin=Number(document.querySelector('[data-now]')?.dataset.now)||Date.now()/1000;
let clockSince=performance.now();
window.sentinelNow=()=>Math.floor(clockOrigin+(performance.now()-clockSince)/1000);
window.sentinelSetClock=seconds=>{clockOrigin=Number(seconds);clockSince=performance.now();update();};
function update(){document.querySelectorAll('[data-until]').forEach(el=>{const n=Math.max(0,Number(el.dataset.until)-window.sentinelNow());el.textContent=n?`${String(Math.floor(n/60)).padStart(2,'0')}:${String(n%60).padStart(2,'0')}`:'Hết hạn';});}window.sentinelUpdateCountdowns=update;update();if(document.querySelector('[data-live-auth]'))setInterval(()=>{if(!document.hidden)update();},1000);
document.addEventListener('submit',e=>{const f=e.target;if(f.matches('form[data-confirm]')&&!confirm(f.dataset.confirm))e.preventDefault();});
