'use strict';
// A visual aid only. Password validation and access decisions stay on the server.
document.addEventListener('input', event => {
  const field=event.target;
  if (!field.matches('input[autocomplete="new-password"]:not([name="confirm"])')) return;
  const label=field.closest('label');
  let note=label.querySelector('.pass-guide');
  if (!note) {
    note=document.createElement('span');
    note.className='pass-guide';
    note.setAttribute('aria-live','polite');
    label.append(note);
  }
  const n=Array.from(field.value).length;
  note.textContent=n===0?'':n<15?'Cần thêm '+(15-n)+' ký tự':n>128?'Tối đa 128 ký tự':n+' ký tự';
  note.classList.toggle('good',n>=15 && n<=128);
});
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload();});

(() => {
  const form=document.querySelector('form.policy-fields');
  if (!form) return;
  const preview=document.getElementById('policy-preview');
  const buttons=[...form.querySelectorAll('[data-limit]')];
  const count=form.elements.lock_after;
  function sync() {
    buttons.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.limit===count.value)));
    const n=Number(count.value),seconds=Number(form.elements.lock_seconds.value);
    const windowSec=Number(form.elements.failure_window.value);
    const duration=s=>s%60===0?s/60+' phút':s+' giây';
    preview.textContent=!form.checkValidity()?'Kiểm tra các giới hạn bên dưới.':
      'Cảnh báo ở lần sai thứ '+(n-1)+'. Khóa khi sai '+n+' lần trong '+duration(windowSec)+
      '. Tự mở sau '+duration(seconds)+'. Bấm Lưu chính sách để áp dụng.';
  }
  for(const b of buttons)b.addEventListener('click',()=>{count.value=b.dataset.limit; sync();});
  form.addEventListener('input',sync);
  sync();
})();
// Reuse the same controls on compact and wide screens.
const liveBar=document.querySelector('.admin-theme .live-toolbar');
if(liveBar) {
  const desktop=matchMedia('(min-width: 801px)');
  const anchor=document.createComment('sync');
  liveBar.before(anchor);
  function mountBar() {
    if(desktop.matches) document.querySelector('.topbar .top-right').before(liveBar);
    else anchor.after(liveBar);
  }
  desktop.addEventListener('change',mountBar);
  mountBar();
}
document.addEventListener('change',e=>{
  if(e.target.matches('.case-form select[name=status]')){
    e.target.form.elements.note.required=['resolved','false_positive'].includes(e.target.value);
  }
});
