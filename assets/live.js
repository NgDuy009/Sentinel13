'use strict';
(() => {
  const toolbar = document.querySelector('[data-live-auth]');
  let channel;
  try {
    // Messages contain no account details. All data comes from a fresh authorized request.
    channel=new BroadcastChannel('sentinel12-'+new URL('.',document.baseURI).pathname);
    channel.postMessage('recheck');
  } catch (_) {}
  if (!toolbar) return;
  const region = document.getElementById('live-region');
  const status = document.getElementById('live-status');
  const refresh = document.getElementById('live-refresh');
  const toggle = document.getElementById('live-toggle');
  const toast = document.getElementById('live-toast');
  const view = toolbar.dataset.liveView;
  const signals=document.getElementById('auto-signals');
  const idle=document.getElementById('idle-panel'), stay=document.getElementById('stay');
  let expires=Number(toolbar.dataset.expiry), stamp='', boundary=0, waiting=false, repeat=false;
  let auto = true;
  try { auto = localStorage.getItem('sentinel-live') !== 'off'; } catch (_) {}
  let timer, controller, toastTimer, running = false, stopped = false, dirty = false, pointer = false, failed = 0, deferred = false;
  let unread = Number(document.querySelector('[data-live-count]')?.textContent || 0);
  function state(text, kind) { status.textContent = text; toolbar.dataset.state = kind; }
  function syncToggle() { toggle.textContent = auto ? 'Tự động: bật' : 'Tự động: tắt'; toggle.setAttribute('aria-pressed', String(auto)); }
  function showToast(text) { toast.textContent = text; toast.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { toast.hidden = true; }, 5500); }
  function blocked() {
    const selection = window.getSelection();
    const edited = region && [...region.querySelectorAll('input:not([type=hidden]),textarea,select')].some(el => el.tagName==='SELECT' ? [...el.options].some(o=>o.selected!==o.defaultSelected) && [...el.options].some(o=>o.defaultSelected) : (el.type==='checkbox'||el.type==='radio') ? el.checked!==el.defaultChecked : el.value!==el.defaultValue);
    return !!(region && (dirty || edited || pointer || region.querySelector('details[open]') || region.contains(document.activeElement) || (selection && !selection.isCollapsed && region.contains(selection.anchorNode))));
  }
  if (region) {
    region.addEventListener('input', () => { dirty = true; });
    region.addEventListener('change', () => { dirty = true; });
    region.addEventListener('pointerdown', () => { pointer = true; });
    window.addEventListener('pointerup', () => { pointer = false; });
    window.addEventListener('pointercancel', () => { pointer = false; });
  }
  function updateCounts(n) {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error('Invalid notification count');
    document.querySelectorAll('[data-live-count]').forEach(el => { el.textContent = String(n); el.hidden = n === 0; });
    document.querySelectorAll('.notify-link').forEach(el => {
      el.classList.toggle('has-unread', n > 0); el.classList.toggle('is-clear', n === 0);
      el.setAttribute('aria-label', n ? `${n} thông báo chưa đọc` : 'Không có thông báo chưa đọc');
    });
    if (n > unread) showToast(`Có ${n} thông báo chưa đọc. Mở chuông để kiểm tra.`);
    unread = n;
  }
  function applyFragment(html, revision) {
    const template = document.createElement('template');
    // HTML comes only from this application's authenticated server renderer.
    template.innerHTML = html;
    // Defense in depth: fragment should contain no executable or embedded documents.
    if (template.content.querySelector('script,iframe,object,embed,base,meta,link')) throw new Error('Invalid fragment');
    
    const oldScroll = [...region.querySelectorAll('.table-wrap,.hourly-scroll')].map(el => el.scrollLeft);
    region.replaceChildren(template.content);
    region.dataset.revision = revision;
    const sessions=region.querySelector('[data-session-count]');
    const total=document.querySelector('[data-sessions-total]');
    if (sessions && total) total.textContent=sessions.dataset.sessionCount+' phiên';
    region.querySelectorAll('.table-wrap,.hourly-scroll').forEach((el,i) => { el.scrollLeft = oldScroll[i] || 0; });
    if (typeof window.sentinelRenderCharts === 'function') window.sentinelRenderCharts(region);
    if (typeof window.sentinelUpdateCountdowns === 'function') window.sentinelUpdateCountdowns();
    deferred = false; dirty = false;
  }
  function schedule(delay = 3000) {
    clearTimeout(timer);
    if (!stopped && auto && !document.hidden) timer = setTimeout(() => poll(false), delay);
  }
  function endSession() {
    stopped = true; clearTimeout(timer);
    // A different or expired session must not leave protected content visible.
    document.body.replaceChildren();
    location.replace('index.php?page=login');
  }
  // No background request ever extends the login. Only a deliberate click can do so.
  function updateSession(data) {
    expires=Number(data.expires);
    window.sentinelSetClock(data.at);
    idle.hidden=expires-window.sentinelNow()>90;
  }
  function showSignals(html) {
    if (typeof html!=='string') return;
    if (html!==signals.dataset.last) {
      const template=document.createElement('template');
      template.innerHTML=html;
      if (template.content.querySelector('script,iframe,object,embed,base,meta,link,form')) throw new Error('Invalid signals');
      const last = signals.querySelector('[data-update-id]')?.dataset.updateId || '0';
      signals.replaceChildren(template.content);
      const change = signals.querySelector('[data-update-id]');
      if (change && Number(change.dataset.updateId) > Number(last)) {
        showToast('Quản trị viên · ' + change.querySelector('.operator-copy b').textContent);
      }
      signals.dataset.last=html;
    }
    window.sentinelUpdateCountdowns();
  }
  function setBoundary() {
    boundary=0;
    for (const el of document.querySelectorAll('[data-until]')) {
      const v=Number(el.dataset.until);
      if(v>window.sentinelNow() && (!boundary||v<boundary))boundary=v;
    }
  }
  function forceUpdate() {
    stamp='';
    if (running) {repeat=true;return;}
    if (auto) schedule(100);
  }
  setBoundary();
  channel?.addEventListener('message',e=>{if(e.data==='recheck')forceUpdate();});
  setInterval(()=>{
    if(stopped||document.hidden) return;
    const now=window.sentinelNow();
    if (boundary && now>=boundary) {boundary=0;forceUpdate();}
    const left=expires-now;
    if (left<=0 && !waiting) {
      waiting=true;
      if (!auto||!navigator.onLine) {endSession();return;}
      forceUpdate();
    }
    if (left<=90) {
      idle.hidden=false;
      document.getElementById('idle-seconds').textContent=left>0?'Còn '+left+' giây.':'Đang xác minh phiên…';
    }
  },1000);
  stay.addEventListener('click',async()=>{
    if (stay.disabled || stopped) return;
    stay.disabled=true;
    try {
      const token=document.querySelector('input[name="csrf"]').value;
      const r=await fetch('index.php?page=continue',{method:'POST',credentials:'same-origin',cache:'no-store',
        body:new URLSearchParams({csrf:token}),signal:AbortSignal.timeout(8000)});
      if (r.status===403 || r.status===401) {endSession();return;}
      if(!r.ok)throw new Error('Unavailable');
      const data=await r.json();
      updateSession(data); waiting=false;
      forceUpdate();
      channel?.postMessage('recheck');
      showToast(expires-window.sentinelNow()>90?'Đã tiếp tục phiên.':'Sắp hết giới hạn 12 giờ. Hãy lưu việc đang làm và đăng nhập lại.');
    } catch (_) {showToast('Chưa thể gia hạn. Hãy kiểm tra kết nối.');}
    finally {stay.disabled=false;}
  });
  async function poll(manual) {
    if (stopped || running || (!manual && (!auto || document.hidden))) return;
    clearTimeout(timer); running = true; refresh.disabled = true;
    controller = new AbortController(); const thisController = controller;
    const timeout = setTimeout(() => thisController.abort(), 8000);
    try {
      const url = new URL('index.php', document.baseURI);
      url.search = location.search; url.searchParams.set('page', 'live'); url.searchParams.set('view', view);
      if (region) url.searchParams.set('rev', region.dataset.revision || '');
      // While a form is being edited, only ask for data on a new change.
      // Once the form is free, fetch the deferred fragment even if the stamp is unchanged.
      if (!manual && stamp && (!deferred || blocked())) url.searchParams.set('stamp',stamp);
      const response = await fetch(url, {credentials:'same-origin',cache:'no-store',signal:thisController.signal,headers:{Accept:'application/json','X-Sentinel-Scope':toolbar.dataset.liveAuth}});
      if (response.status === 401 || response.status === 403) { endSession(); return; }
      if (!response.ok) throw new Error('Server unavailable');
      const data = await response.json();
      if (data.auth !== toolbar.dataset.liveAuth || data.view !== view) { endSession(); return; }
      updateSession(data);
      waiting=false;
      if (!data.unchanged) {
        updateCounts(data.unread);
        const queue=document.querySelector('[data-support-count]');
        if(queue&&Number.isSafeInteger(data.support)){
          if(data.support>Number(queue.textContent))showToast('Có yêu cầu hỗ trợ truy cập mới.');
          queue.textContent=String(data.support);queue.hidden=!data.support;
        }
        showSignals(data.signals);
      }
      if (!repeat) stamp=data.stamp||'';
      if (region && typeof data.html === 'string' && /^[a-f0-9]{64}$/.test(data.revision) && data.revision !== region.dataset.revision) {
        if (blocked() && !manual) { deferred = true; }
        else if (manual && blocked() && !confirm('Có thao tác chưa lưu. Bạn muốn cập nhật và bỏ phần chưa lưu?')) { deferred = true; }
        else { applyFragment(data.html, data.revision); }
      } else if (region && data.revision === region.dataset.revision) { deferred = false; }
      setBoundary();
      failed = 0;
      const time = new Date(data.at * 1000).toLocaleTimeString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh',hour12:false});
      state(deferred ? 'Có dữ liệu mới · đang giữ thao tác của bạn' : (auto ? (region?'Đồng bộ ':'Cảnh báo ')+time : 'Đã cập nhật '+time+' · tự động tắt'), deferred ? 'pending' : 'ok');
    } catch (_) {
      if (document.hidden || (!auto && !manual)) return;
      if (expires<=window.sentinelNow()) {endSession();return;}
      failed = Math.min(3,failed+1); state('Mất kết nối · đang giữ dữ liệu gần nhất','error');
    } finally {
      clearTimeout(timeout); running = false; refresh.disabled = false;
      const urgent=repeat;
      if(repeat) {stamp='';repeat=false;}
      schedule(urgent?120:failed?Math.min(30000,3000*2**failed):3000);
    }
  }
  toggle.addEventListener('click', () => {
    auto = !auto; try { localStorage.setItem('sentinel-live', auto ? 'on' : 'off'); } catch (_) {}
    syncToggle(); clearTimeout(timer);
    if (auto) forceUpdate(); else { controller?.abort(); state('Đã tạm dừng đồng bộ','pending'); }
  });
  refresh.addEventListener('click', () => {
    if (!region) { if (confirm('Tải lại trang để cập nhật? Dữ liệu chưa lưu có thể bị mất.')) location.reload(); }
    else poll(true);
  });
  document.addEventListener('visibilitychange', () => { if (document.hidden) { clearTimeout(timer); controller?.abort(); } else if (auto) { forceUpdate(); } });
  window.addEventListener('online',forceUpdate);
  window.addEventListener('offline',()=>{
    if(auto){state('Mất kết nối · đang giữ dữ liệu gần nhất','error');controller?.abort();}
  });
  window.addEventListener('pagehide', () => { stopped=true;clearTimeout(timer);controller?.abort();channel?.close(); });
  window.addEventListener('pageshow', e => { if(e.persisted && auto) schedule(100); });
  syncToggle(); if (auto) schedule(300); else state('Đã tạm dừng đồng bộ','pending');
})();
